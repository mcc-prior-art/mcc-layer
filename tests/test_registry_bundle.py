"""Signed registry bundles (F2): the agent and operator registries are signed
by the operator's provisioning key, and no service loads an older version
than one already loaded.

Before this change (reproduced in ``test_baseline_*``) the registry was a
plain file: whoever could write it could register an agent, un-revoke a
credential or restore an old copy, and every service loaded it, in
enforcement mode too.
"""
from __future__ import annotations

import base64
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from mcc_core.agent_identity import AgentCredentialConfigError, AgentCredentialRegistry, hash_agent_key
from mcc_core.operator_signature import operator_registry_from_env
from mcc_core.registry_bundle import (
    InMemoryRegistryVersionStore, RedisRegistryVersionStore, RegistryBundleError, sign_bundle,
    verify_bundle,
)

ROOT = Path(__file__).resolve().parents[1]
TENANT = "tenant-1"
A_KEY, B_KEY = "agent-a-key-" + "x" * 40, "agent-b-key-" + "y" * 40

AGENTS = {"agents": [
    {"credential_id": "cred-a", "tenant_id": TENANT, "principal_id": "agent/a",
     "key_sha256": hash_agent_key(A_KEY), "status": "active"},
    {"credential_id": "cred-b", "tenant_id": TENANT, "principal_id": "agent/b",
     "key_sha256": hash_agent_key(B_KEY), "status": "revoked"},
]}


def _pub_b64(key: Ed25519PrivateKey) -> str:
    raw = key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return base64.b64encode(raw).decode("ascii")


OPERATOR_KEY = Ed25519PrivateKey.generate()
OPERATORS = {"operators": [
    {"credential_id": "op-anna", "tenant_id": TENANT, "principal_id": "operator/anna",
     "public_key": _pub_b64(OPERATOR_KEY), "status": "active"}]}


@pytest.fixture
def prov(tmp_path):
    """The provisioning key pair: private key stays here, the service gets the
    public key file."""
    key = Ed25519PrivateKey.generate()
    pub = tmp_path / "provisioning.pub"
    pub.write_text(_pub_b64(key) + "\n")
    return key, str(pub)


def _write(tmp_path, name, document):
    path = tmp_path / name
    path.write_text(json.dumps(document))
    return str(path)


def _bundle(key, registry=AGENTS, *, kind="agents", version=1):
    return sign_bundle(registry, kind=kind, version=version, issued_at=1_798_761_600, private_key=key)


def _env(pub, **over):
    return {"MCC_REGISTRY_BUNDLE_PUBLIC_KEY": pub, "MCC_REGISTRY_VERSION_BACKEND": "memory", **over}


def _status(registry, key):
    res = registry.resolve(key, tenant_id=TENANT)
    return res.agent.principal_id if res.agent is not None else res.error


# ---- baseline: what a plain registry file allowed ----

def test_baseline_a_plain_registry_edited_by_anyone_loads_in_reference_mode(tmp_path):
    forged = json.loads(json.dumps(AGENTS))
    forged["agents"][1]["status"] = "active"                  # un-revoke B by editing the file
    registry = AgentCredentialRegistry.from_file(_write(tmp_path, "a.json", forged), env={})
    assert _status(registry, B_KEY) == "agent/b"


def test_enforcement_refuses_a_plain_registry(tmp_path):
    path = _write(tmp_path, "a.json", AGENTS)
    with pytest.raises(RegistryBundleError, match="signed bundle"):
        AgentCredentialRegistry.from_file(path, env={"MCC_DEPLOYMENT_MODE": "enforcement"})
    env = {"MCC_DEPLOYMENT_MODE": "enforcement",
           "MCC_OPERATOR_CREDENTIALS_CONFIG": _write(tmp_path, "o.json", OPERATORS)}
    with pytest.raises(RegistryBundleError, match="signed bundle"):
        operator_registry_from_env(env)


# ---- valid bundles load ----

def test_a_valid_agents_bundle_loads_the_registry_unchanged(tmp_path, prov):
    key, pub = prov
    registry = AgentCredentialRegistry.from_file(_write(tmp_path, "a.json", _bundle(key)), env=_env(pub))
    assert _status(registry, A_KEY) == "agent/a"
    assert _status(registry, B_KEY) != "agent/b"              # still revoked


def test_a_valid_operators_bundle_loads(tmp_path, prov):
    key, pub = prov
    path = _write(tmp_path, "o.json", _bundle(key, OPERATORS, kind="operators"))
    operators = operator_registry_from_env({**_env(pub), "MCC_OPERATOR_CREDENTIALS_CONFIG": path})
    assert operators.has_credential("op-anna")


# ---- forged or altered bundles ----

@pytest.mark.parametrize("edit", [
    lambda b: b["bundle"]["registry"]["agents"][1].update(status="active"),          # un-revoke
    lambda b: b["bundle"]["registry"]["agents"].append(
        {"credential_id": "cred-x", "tenant_id": TENANT, "principal_id": "agent/x",
         "key_sha256": "0" * 64, "status": "active"}),                                # add an agent
    lambda b: b["bundle"]["registry"]["agents"][0].update(principal_id="agent/b"),   # rebind a key
    lambda b: b["bundle"].update(version=99),                                         # raise the version
    lambda b: b["bundle"].update(kind="operators"),
    lambda b: b.update(signature=base64.b64encode(b"\0" * 64).decode()),
    lambda b: b.update(signature="not base64!"),
], ids=["unrevoke", "add-agent", "rebind", "version", "kind", "zero-signature", "garbage-signature"])
def test_any_change_after_signing_is_refused(tmp_path, prov, edit):
    key, pub = prov
    bundle = _bundle(key)
    edit(bundle)
    with pytest.raises(RegistryBundleError, match="signature"):
        AgentCredentialRegistry.from_file(_write(tmp_path, "a.json", bundle), env=_env(pub))


def test_a_bundle_signed_by_another_key_is_refused(tmp_path, prov):
    _, pub = prov
    bundle = _bundle(Ed25519PrivateKey.generate())
    with pytest.raises(RegistryBundleError, match="signature"):
        AgentCredentialRegistry.from_file(_write(tmp_path, "a.json", bundle), env=_env(pub))


def test_an_agents_bundle_is_not_an_operators_registry_and_back(tmp_path, prov):
    key, pub = prov
    agents = _write(tmp_path, "a.json", _bundle(key))
    with pytest.raises(RegistryBundleError, match="'agents'"):
        operator_registry_from_env({**_env(pub), "MCC_OPERATOR_CREDENTIALS_CONFIG": agents})
    operators = _write(tmp_path, "o.json", _bundle(key, OPERATORS, kind="operators"))
    with pytest.raises(RegistryBundleError, match="'operators'"):
        AgentCredentialRegistry.from_file(operators, env=_env(pub))


@pytest.mark.parametrize("document,match", [
    ({"bundle": {}}, "must be"),
    ({"bundle": {}, "signature": "", "extra": 1}, "must be"),
    ("not an object", "must be"),
], ids=["no-signature", "extra-field", "not-object"])
def test_malformed_bundles_are_refused(tmp_path, prov, document, match):
    _, pub = prov
    with pytest.raises(RegistryBundleError, match=match):
        AgentCredentialRegistry.from_file(_write(tmp_path, "a.json", document), env=_env(pub))


@pytest.mark.parametrize("field,value", [
    ("version", 0), ("version", True), ("version", "3"), ("issued_at", -1), ("format", "other/1"),
])
def test_signed_but_invalid_fields_are_refused(tmp_path, prov, field, value):
    key, pub = prov
    bundle = _bundle(key)["bundle"]
    bundle[field] = value
    resigned = {"bundle": bundle,
                "signature": base64.b64encode(key.sign(__import__(
                    "mcc_core.signing", fromlist=["canonical_bytes"]).canonical_bytes(bundle))).decode()}
    with pytest.raises(RegistryBundleError):
        AgentCredentialRegistry.from_file(_write(tmp_path, "a.json", resigned), env=_env(pub))


def test_a_signed_registry_that_is_itself_invalid_is_still_refused(tmp_path, prov):
    key, pub = prov
    bad = {"agents": [dict(AGENTS["agents"][0], status="maybe")]}
    with pytest.raises(AgentCredentialConfigError, match="status"):
        AgentCredentialRegistry.from_file(_write(tmp_path, "a.json", _bundle(key, bad)), env=_env(pub))


def test_reference_mode_without_the_key_refuses_a_bundle_rather_than_unwrap_it(tmp_path, prov):
    key, _ = prov
    with pytest.raises(RegistryBundleError, match="MCC_REGISTRY_BUNDLE_PUBLIC_KEY is not set"):
        AgentCredentialRegistry.from_file(_write(tmp_path, "a.json", _bundle(key)), env={})


def test_an_unusable_public_key_setting_refuses(tmp_path, prov):
    key, _ = prov
    path = _write(tmp_path, "a.json", _bundle(key))
    with pytest.raises(RegistryBundleError, match="cannot read"):
        AgentCredentialRegistry.from_file(path, env=_env(str(tmp_path / "absent.pub")))
    bad = tmp_path / "bad.pub"
    bad.write_text("not a key")
    with pytest.raises(AgentCredentialConfigError, match="MCC_REGISTRY_BUNDLE_PUBLIC_KEY"):
        AgentCredentialRegistry.from_file(path, env=_env(str(bad)))


# ---- rollback ----

def _load(store, key, version, pub_key_id="k"):
    return verify_bundle(_bundle(key, version=version), kind="agents", public_key=key.public_key(),
                         key_id=pub_key_id, version_store=store)


def test_an_older_version_is_refused_the_same_and_newer_load():
    key, store = Ed25519PrivateKey.generate(), InMemoryRegistryVersionStore()
    _load(store, key, 5)
    _load(store, key, 5)                                     # restart / another replica
    with pytest.raises(RegistryBundleError, match="rollback"):
        _load(store, key, 4)
    _load(store, key, 6)
    with pytest.raises(RegistryBundleError, match="rollback"):
        _load(store, key, 5)


def test_a_refused_bundle_does_not_move_the_high_water_mark():
    key, store = Ed25519PrivateKey.generate(), InMemoryRegistryVersionStore()
    forged = _bundle(key, version=9)
    forged["bundle"]["registry"]["agents"][1]["status"] = "active"
    with pytest.raises(RegistryBundleError, match="signature"):
        verify_bundle(forged, kind="agents", public_key=key.public_key(), key_id="k", version_store=store)
    _load(store, key, 2)                                     # still loadable: 9 was never recorded


def test_marks_are_kept_per_kind_and_per_provisioning_key():
    key, store = Ed25519PrivateKey.generate(), InMemoryRegistryVersionStore()
    _load(store, key, 7)
    verify_bundle(_bundle(key, OPERATORS, kind="operators", version=1), kind="operators",
                  public_key=key.public_key(), key_id="k", version_store=store)
    other = Ed25519PrivateKey.generate()
    _load(store, other, 1, pub_key_id="other")


def test_a_store_that_fails_refuses_the_load():
    class Down:
        def advance(self, key, version):
            raise ConnectionError("redis down")
    key = Ed25519PrivateKey.generate()
    with pytest.raises(RegistryBundleError, match="high-water"):
        _load(Down(), key, 1)


def test_enforcement_refuses_a_process_local_high_water_mark(tmp_path, prov):
    key, pub = prov
    path = _write(tmp_path, "a.json", _bundle(key))
    with pytest.raises(RegistryBundleError, match="MCC_REGISTRY_VERSION_BACKEND=memory"):
        AgentCredentialRegistry.from_file(path, env=_env(pub, MCC_DEPLOYMENT_MODE="enforcement"))
    with pytest.raises(RegistryBundleError, match="MCC_REDIS_URL"):
        AgentCredentialRegistry.from_file(path, env=_env(
            pub, MCC_DEPLOYMENT_MODE="enforcement", MCC_REGISTRY_VERSION_BACKEND="redis"))
    with pytest.raises(RegistryBundleError, match="unknown"):
        AgentCredentialRegistry.from_file(path, env=_env(pub, MCC_REGISTRY_VERSION_BACKEND="file"))


# ---- real Redis: two services share the high-water mark ----

@pytest.fixture
def real_redis():
    from tests.ha._redis_lab import REDIS_SERVER_BIN, RealRedisServer
    if not REDIS_SERVER_BIN:
        pytest.skip("redis-server not installed")
    server = RealRedisServer().start()
    yield server
    server.kill()


def _redis_env(pub, url, **over):
    return _env(pub, MCC_DEPLOYMENT_MODE="enforcement", MCC_REGISTRY_VERSION_BACKEND="redis",
                MCC_REDIS_URL=url, **over)


def test_real_redis_rollback_seen_by_another_service(tmp_path, prov, real_redis):
    key, pub = prov
    v3 = _write(tmp_path, "v3.json", _bundle(key, version=3))
    v2 = _write(tmp_path, "v2.json", _bundle(key, version=2))
    # Service 1 loads v3; service 2 (its own client, same Redis) is then
    # handed the older v2 and refuses; v3 still loads on service 2.
    AgentCredentialRegistry.from_file(v3, env=_redis_env(pub, real_redis.url))
    with pytest.raises(RegistryBundleError, match="rollback"):
        AgentCredentialRegistry.from_file(v2, env=_redis_env(pub, real_redis.url))
    AgentCredentialRegistry.from_file(v3, env=_redis_env(pub, real_redis.url))


def test_real_redis_concurrent_advance_keeps_the_highest():
    import redis
    from concurrent.futures import ThreadPoolExecutor
    from tests.ha._redis_lab import REDIS_SERVER_BIN, RealRedisServer
    if not REDIS_SERVER_BIN:
        pytest.skip("redis-server not installed")
    server = RealRedisServer().start()
    try:
        stores = [RedisRegistryVersionStore(redis.Redis.from_url(server.url, decode_responses=True))
                  for _ in range(8)]
        with ThreadPoolExecutor(8) as pool:
            list(pool.map(lambda i: stores[i % 8].advance("m", i), range(1, 201)))
        assert stores[0].advance("m", 1) == 200
    finally:
        server.kill()


def test_real_redis_down_refuses(tmp_path, prov, real_redis):
    key, pub = prov
    path = _write(tmp_path, "a.json", _bundle(key))
    real_redis.kill()
    with pytest.raises(RegistryBundleError, match="high-water"):
        AgentCredentialRegistry.from_file(path, env=_redis_env(pub, real_redis.url))


# ---- real services, fresh processes ----

def _start(module, tmp_path, **env):
    base = {k: v for k, v in os.environ.items() if not k.startswith("MCC_")}
    base["PYTHONPATH"] = os.pathsep.join([str(ROOT / "src"), str(ROOT), os.environ.get("PYTHONPATH", "")])
    base.update({f"MCC_{b}_BACKEND": "redis" for b in (
        "NONCE", "IDEMPOTENCY", "VELOCITY", "APPROVAL", "CHALLENGE", "REVOCATION", "PROPOSAL")})
    base.update(MCC_AUDIT_LOG_PATH=str(tmp_path / "main.jsonl"),
                MCC_GATEWAY_AUDIT_LOG_PATH=str(tmp_path / "gateway.jsonl"),
                MCC_EGRESS_AUDIT_LOG_PATH=str(tmp_path / "egress.jsonl"))
    base.update(env)
    return subprocess.run([sys.executable, "-c", f"import {module}; print('STARTED')"],
                          cwd=ROOT, env=base, capture_output=True, text=True, timeout=60)


def _service_envs(tmp_path):
    from tests.test_enforcement_startup import _egress_env, _main_env
    key = Ed25519PrivateKey.generate()
    pem = tmp_path / "signing.pem"
    pem.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                      serialization.NoEncryption()))
    return {"main": _main_env(str(pem)), "egress_proxy.app": _egress_env(str(pem))}


@pytest.mark.parametrize("module", ["main", "egress_proxy.app"])
def test_services_start_only_with_a_valid_current_bundle(module, tmp_path, prov, real_redis):
    key, pub = prov
    env = {**_service_envs(tmp_path)[module], "MCC_REGISTRY_BUNDLE_PUBLIC_KEY": pub,
           "MCC_REGISTRY_VERSION_BACKEND": "redis", "MCC_REDIS_URL": real_redis.url}
    tenant = env.get("MCC_EGRESS_TENANT_ID", TENANT)
    registry = {"agents": [dict(a, tenant_id=tenant) for a in AGENTS["agents"]]}
    good = _write(tmp_path, "v2.json", _bundle(key, registry, version=2))
    old = _write(tmp_path, "v1.json", _bundle(key, registry, version=1))
    forged = _bundle(key, registry, version=3)
    forged["bundle"]["registry"]["agents"][1]["status"] = "active"
    forged = _write(tmp_path, "forged.json", forged)
    plain = _write(tmp_path, "plain.json", registry)

    r = _start(module, tmp_path, **env, MCC_AGENT_CREDENTIALS_CONFIG=good)
    assert "STARTED" in r.stdout, r.stderr[-2000:]
    for path, reason in ((old, "rollback"), (forged, "signature"), (plain, "a registry bundle must be")):
        r = _start(module, tmp_path, **env, MCC_AGENT_CREDENTIALS_CONFIG=path)
        assert r.returncode != 0 and "STARTED" not in r.stdout
        assert "RegistryBundleError" in r.stderr and reason in r.stderr
        assert A_KEY not in r.stderr and B_KEY not in r.stderr


# ---- the operator's script ----

def test_the_signing_script_round_trip(tmp_path, capsys):
    import runpy
    priv, pub = tmp_path / "p.pem", tmp_path / "p.pub"
    reg = _write(tmp_path, "agents.json", AGENTS)
    out = tmp_path / "agents.bundle.json"

    def run(*args):
        sys.argv = ["sign_registry_bundle.py", *args]
        with pytest.raises(SystemExit) as done:
            runpy.run_path(str(ROOT / "scripts/sign_registry_bundle.py"), run_name="__main__")
        return done.value.code

    assert run("keygen", "--private", str(priv), "--public", str(pub)) == 0
    assert oct(priv.stat().st_mode & 0o777) == "0o600"
    assert run("sign", "--kind", "agents", "--version", "4", "--private", str(priv),
               "--registry", reg, "--out", str(out)) == 0
    assert run("sign", "--kind", "operators", "--version", "4", "--private", str(priv),
               "--registry", reg, "--out", str(tmp_path / "x.json")) == 2   # not an operators file
    printed = capsys.readouterr()
    assert "PRIVATE" not in printed.out + printed.err
    registry = AgentCredentialRegistry.from_file(str(out), env=_env(str(pub)))
    assert _status(registry, A_KEY) == "agent/a"
