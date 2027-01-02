"""MCC_DEPLOYMENT_MODE=enforcement must not start on development settings.

Finding (2026-12-30): with every state backend on Redis, an enforcement
gateway still started with an ephemeral signing key, the published
``demo-key`` and ``observe`` mode, in which no verdict is enforced.
"""

from __future__ import annotations

import os
import subprocess
import sys
import tempfile
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization

from mcc_core import (
    AuditLog,
    DecisionEngine,
    EnforcementConfigError,
    PolicyBundle,
    SigningKey,
)
from mcc_core.deployment_mode import (
    PUBLISHED_API_KEYS,
    api_key_problem,
    refuse_development_settings,
    service_key_problems,
)

ROOT = Path(__file__).resolve().parents[1]
AGENT_KEY = "a-long-enough-agent-key-0001"
OPERATOR_KEY = "a-long-enough-operator-key-01"
POLICY_FILE_HASH = PolicyBundle.from_file(str(ROOT / "policies" / "mcc.rego")).policy_hash


@pytest.fixture(scope="module")
def pem(tmp_path_factory):
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    path = tmp_path_factory.mktemp("keys") / "signing.pem"
    path.write_bytes(Ed25519PrivateKey.generate().private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption()))
    return str(path)


# ---- the key rules ----

@pytest.mark.parametrize("key", sorted(PUBLISHED_API_KEYS) + [
    "", "   ", None, " Demo-Key ", "change-me-agent-key-that-is-long", "CHANGEME" * 4, "short-key"])
def test_unusable_api_keys_are_reported_without_the_value(key):
    problem = api_key_problem("MCC_X_API_KEY", key)
    assert problem and problem.startswith("MCC_X_API_KEY")
    if key and key.strip():
        assert key.strip() not in problem


def test_usable_keys_and_disabled_operator_are_accepted():
    ok = dict(api_key_name="A", api_key=AGENT_KEY, operator_key_name="O")
    assert service_key_problems(**ok, operator_key="") == []
    assert service_key_problems(**ok, operator_key=OPERATOR_KEY) == []


def test_operator_key_must_differ_from_the_agent_key():
    problems = service_key_problems(api_key_name="A", api_key=AGENT_KEY,
                                    operator_key_name="O", operator_key=AGENT_KEY)
    assert len(problems) == 1 and "O equals A" in problems[0]


def test_every_problem_is_listed_and_none_means_no_error():
    refuse_development_settings([None, ""])
    with pytest.raises(EnforcementConfigError) as exc:
        refuse_development_settings(["first", None, "second"])
    assert exc.value.problems == ["first", "second"]


def test_published_key_list_covers_the_keys_shipped_in_this_repository():
    """A demo key added to a compose or example env file must be added to
    PUBLISHED_API_KEYS (or be a change-me placeholder)."""
    import re

    files = [*ROOT.glob("docker-compose*.yml"), ROOT / ".env.pilot.example",
             *(ROOT / "deploy" / "pilot").glob(".env*example")]
    pattern = re.compile(r"^\s*MCC_[A-Z_]*API_KEY\s*[:=]\s*[\"']?([A-Za-z0-9_-]+)[\"']?\s*$", re.M)
    found = {m for f in files for m in pattern.findall(f.read_text(encoding="utf-8"))}
    assert found, "pattern matched nothing: the check is vacuous"
    assert [k for k in sorted(found) if api_key_problem("K", k) is None] == []


# ---- real processes ----

_REDIS = []


def _redis_url():
    """A real redis-server, shared by this module's fresh-process starts.
    Enforcement requires the shared Redis clock (MCC_TIME_TRUST_BACKEND=redis),
    which the audit-integrity startup pass samples, so an unreachable URL
    would (correctly) refuse every start."""
    if not _REDIS:
        from tests.ha._redis_lab import RealRedisServer
        import atexit
        server = RealRedisServer().start()
        atexit.register(server.kill)
        _REDIS.append(server)
    return _REDIS[0].url


def _start(module, tmp_path, **env):
    """Import a service module in a fresh process, as uvicorn would."""
    redis = {f"MCC_{b}_BACKEND": "redis" for b in (
        "NONCE", "IDEMPOTENCY", "VELOCITY", "APPROVAL", "CHALLENGE", "REVOCATION", "PROPOSAL")}
    base = {k: v for k, v in os.environ.items() if not k.startswith("MCC_")}
    base["PYTHONPATH"] = os.pathsep.join(
        [str(ROOT / "src"), str(ROOT), os.environ.get("PYTHONPATH", "")])
    base.update(redis, MCC_REDIS_URL=_redis_url(),
                MCC_AUDIT_LOG_PATH=str(tmp_path / "main.jsonl"),
                MCC_GATEWAY_AUDIT_LOG_PATH=str(tmp_path / "gateway.jsonl"),
                MCC_EGRESS_AUDIT_LOG_PATH=str(tmp_path / "egress.jsonl"))
    base.update(env)
    return subprocess.run([sys.executable, "-c", f"import {module}; print('STARTED')"],
                          cwd=ROOT, env=base, capture_output=True, text=True, timeout=60)


def _gateway_env(pem, **over):
    return {"MCC_DEPLOYMENT_MODE": "enforcement", "MCC_TIME_TRUST_BACKEND": "redis", "MCC_GATEWAY_API_KEY": AGENT_KEY,
            "MCC_GATEWAY_OPERATOR_API_KEY": OPERATOR_KEY, "MCC_GATEWAY_MODE": "inline",
            "MCC_GATEWAY_SIGNING_KEY_PATH": pem, "MCC_APPROVER_SIGNING_KEY_PATH": pem,
            # First start of a new deployment: its audit log is still empty.
            "MCC_AUDIT_INTEGRITY_ALLOW_EMPTY_BOOTSTRAP": "1", **over}


def _main_env(pem, **over):
    return {"MCC_DEPLOYMENT_MODE": "enforcement", "MCC_TIME_TRUST_BACKEND": "redis", "MCC_API_KEY": AGENT_KEY,
            "MCC_SIGNING_KEY_PATH": pem, "MCC_POLICY_EXPECTED_HASH": POLICY_FILE_HASH,
            # First start of a new deployment: its audit log is still empty.
            "MCC_AUDIT_INTEGRITY_ALLOW_EMPTY_BOOTSTRAP": "1", **over}


def _egress_env(pem, **over):
    return {"MCC_DEPLOYMENT_MODE": "enforcement", "MCC_TIME_TRUST_BACKEND": "redis", "MCC_EGRESS_API_KEY": AGENT_KEY,
            "MCC_EGRESS_OPERATOR_API_KEY": OPERATOR_KEY, "MCC_EGRESS_SIGNING_KEY_PATH": pem,
            "MCC_EGRESS_ALLOWED_PATHS": "/charge", "MCC_EGRESS_ALLOWED_BODY_FIELDS": "amount",
            "MCC_EGRESS_TENANT_ID": "tenant-prod",
            # First start of a new deployment: its audit log is still empty.
            "MCC_AUDIT_INTEGRITY_ALLOW_EMPTY_BOOTSTRAP": "1", **over}


@pytest.mark.parametrize("name", ["MCC_EGRESS_ALLOWED_PATHS", "MCC_EGRESS_ALLOWED_BODY_FIELDS"])
def test_the_enforcement_egress_proxy_needs_its_path_and_body_lists(name, pem, tmp_path):
    env = _egress_env(pem)
    del env[name]
    r = _start("egress_proxy.app", tmp_path, **env)
    assert r.returncode != 0 and "EnforcementConfigError" in r.stderr and name in r.stderr
    # Set but empty is a decision ("none"), not a missing setting.
    assert "STARTED" in _start("egress_proxy.app", tmp_path, **{**env, name: ""}).stdout


def test_the_enforcement_egress_proxy_needs_a_refusal_limit(pem, tmp_path):
    r = _start("egress_proxy.app", tmp_path, **_egress_env(pem, MCC_EGRESS_MAX_REFUSALS="0"))
    assert r.returncode != 0 and "MCC_EGRESS_MAX_REFUSALS" in r.stderr


def test_the_reported_configuration_is_refused_with_every_reason(tmp_path):
    r = _start("gateway.app", tmp_path, MCC_DEPLOYMENT_MODE="enforcement")
    assert r.returncode != 0 and "STARTED" not in r.stdout
    assert "EnforcementConfigError" in r.stderr
    for setting in ("MCC_GATEWAY_API_KEY", "MCC_GATEWAY_SIGNING_KEY_PATH", "MCC_GATEWAY_MODE"):
        assert setting in r.stderr


@pytest.mark.parametrize("module,env", [
    ("gateway.app", _gateway_env), ("main", _main_env), ("egress_proxy.app", _egress_env)])
def test_a_production_configuration_starts(module, env, pem, tmp_path):
    r = _start(module, tmp_path, **env(pem))
    assert "STARTED" in r.stdout, r.stderr[-2000:]


@pytest.mark.parametrize("module", ["gateway.app", "main", "egress_proxy.app"])
def test_reference_mode_still_starts_on_defaults(module, tmp_path):
    r = _start(module, tmp_path, **DEV_KEY)
    assert "STARTED" in r.stdout, r.stderr[-2000:]


@pytest.mark.parametrize("module", ["gateway.app", "main", "egress_proxy.app"])
def test_unknown_deployment_mode_refuses_startup(module, tmp_path):
    r = _start(module, tmp_path, MCC_DEPLOYMENT_MODE="production")
    assert r.returncode != 0 and "DeploymentModeConfigError" in r.stderr


@pytest.mark.parametrize("module,env", [
    ("gateway.app", _gateway_env), ("main", _main_env), ("egress_proxy.app", _egress_env)])
@pytest.mark.parametrize("clock", ["local", ""])
def test_enforcement_refuses_each_process_trusting_its_own_clock(module, env, clock, pem, tmp_path):
    """T-04: every service of an enforcement deployment checks time against the
    shared, validated Redis clock, never only its own."""
    r = _start(module, tmp_path, **env(pem, MCC_TIME_TRUST_BACKEND=clock))
    assert r.returncode != 0 and "STARTED" not in r.stdout
    assert "EnforcementConfigError" in r.stderr and "MCC_TIME_TRUST_BACKEND" in r.stderr


@pytest.mark.parametrize("module,env,override,named", [
    ("gateway.app", _gateway_env, {"MCC_GATEWAY_API_KEY": "demo-key"}, "MCC_GATEWAY_API_KEY"),
    ("gateway.app", _gateway_env, {"MCC_GATEWAY_OPERATOR_API_KEY": "op-key"},
     "MCC_GATEWAY_OPERATOR_API_KEY"),
    ("gateway.app", _gateway_env, {"MCC_GATEWAY_OPERATOR_API_KEY": AGENT_KEY},
     "MCC_GATEWAY_OPERATOR_API_KEY equals"),
    ("gateway.app", _gateway_env, {"MCC_GATEWAY_MODE": "observe"}, "MCC_GATEWAY_MODE"),
    ("gateway.app", _gateway_env, {"MCC_GATEWAY_SIGNING_KEY_PATH": ""},
     "MCC_GATEWAY_SIGNING_KEY_PATH"),
    ("gateway.app", _gateway_env, {"MCC_APPROVER_SIGNING_KEY_PATH": ""},
     "MCC_APPROVER_SIGNING_KEY_PATH"),
    ("gateway.app", _gateway_env, {"MCC_REQUIRE_AUDIT_INTEGRITY": "0"},
     "MCC_REQUIRE_AUDIT_INTEGRITY"),
    ("main", _main_env, {"MCC_API_KEY": "demo-key"}, "MCC_API_KEY"),
    ("main", _main_env, {"MCC_SIGNING_KEY_PATH": ""}, "MCC_SIGNING_KEY_PATH"),
    ("main", _main_env, {"MCC_SIGNING_KEY_PATH": "", "MCC_ALLOW_EPHEMERAL_SIGNING_KEY": "true"},
     "MCC_SIGNING_KEY_PATH"),
    ("main", _main_env, {"MCC_POLICY_EXPECTED_HASH": ""}, "MCC_POLICY_EXPECTED_HASH"),
    ("main", _main_env, {"MCC_USE_OPA": "false"}, "MCC_USE_OPA"),
    ("main", _main_env, {"MCC_CONSENSUS_TRUST_CONFIG": "/x.json"}, "MCC_GOVERNANCE_BACKEND"),
    ("egress_proxy.app", _egress_env, {"MCC_EGRESS_API_KEY": "egress-demo-key"},
     "MCC_EGRESS_API_KEY"),
    ("egress_proxy.app", _egress_env, {"MCC_EGRESS_SIGNING_KEY_PATH": ""},
     "MCC_EGRESS_SIGNING_KEY_PATH"),
    ("egress_proxy.app", _egress_env, {"MCC_EGRESS_ALLOW_HTTP": "true"}, "plain HTTP"),
    ("egress_proxy.app", _egress_env, {"MCC_EGRESS_REQUIRE_HTTPS": "false"}, "plain HTTP"),
    ("egress_proxy.app", _egress_env, {"MCC_EGRESS_ALLOW_LOOPBACK": "true"},
     "MCC_EGRESS_ALLOW_LOOPBACK"),
    ("egress_proxy.app", _egress_env, {"MCC_EGRESS_TENANT_ID": "governed-agent-demo"},
     "MCC_EGRESS_TENANT_ID"),
])
def test_each_development_setting_alone_refuses_startup(module, env, override, named, pem, tmp_path):
    r = _start(module, tmp_path, **env(pem, **override))
    assert r.returncode != 0 and "STARTED" not in r.stdout
    assert "EnforcementConfigError" in r.stderr and named in r.stderr
    # The refusal names settings, never a configured key.
    assert AGENT_KEY not in r.stderr and OPERATOR_KEY not in r.stderr


# ---- audit integrity is mandatory for the enforcement gateway ----

def _gateway_log(tmp_path, entries=3):
    log = AuditLog(str(tmp_path / "gateway.jsonl"))
    for i in range(entries):
        log.append({"i": i})
    return Path(log.path)


def test_enforcement_starts_on_an_intact_audit_log_without_the_bootstrap_flag(pem, tmp_path):
    _gateway_log(tmp_path)
    r = _start("gateway.app", tmp_path,
               **_gateway_env(pem, MCC_AUDIT_INTEGRITY_ALLOW_EMPTY_BOOTSTRAP=""))
    assert "STARTED" in r.stdout, r.stderr[-2000:]


def test_enforcement_refuses_a_tampered_audit_log(pem, tmp_path):
    """Before: started, and issued authority on top of a broken chain."""
    path = _gateway_log(tmp_path)
    lines = path.read_text().splitlines(keepends=True)
    path.write_text(lines[0].replace('"i": 0', '"i": 7') + "".join(lines[1:]))
    for bootstrap in ("", "1"):
        r = _start("gateway.app", tmp_path,
                   **_gateway_env(pem, MCC_AUDIT_INTEGRITY_ALLOW_EMPTY_BOOTSTRAP=bootstrap))
        assert r.returncode != 0 and "STARTED" not in r.stdout
        assert "did not report HEALTHY" in r.stderr


def test_enforcement_refuses_a_missing_audit_log_unless_bootstrap_is_explicit(pem, tmp_path):
    r = _start("gateway.app", tmp_path,
               **_gateway_env(pem, MCC_AUDIT_INTEGRITY_ALLOW_EMPTY_BOOTSTRAP=""))
    assert r.returncode != 0 and "MCC_AUDIT_INTEGRITY_ALLOW_EMPTY_BOOTSTRAP" in r.stderr


# ---- main.py and the egress proxy: the same control (they used to lack it) ----

_RUNTIME_LOGS = {"main": "main.jsonl", "egress_proxy.app": "egress.jsonl"}
_RUNTIME_ENVS = {"main": _main_env, "egress_proxy.app": _egress_env}


def _runtime_log(tmp_path, module) -> Path:
    from mcc_core.audit import AuditLog
    log = AuditLog(str(tmp_path / _RUNTIME_LOGS[module]))
    for i in range(3):
        log.append({"i": i})
    return Path(log.path)


@pytest.mark.parametrize("module", ["main", "egress_proxy.app"])
def test_runtime_starts_on_an_intact_audit_log_without_the_bootstrap_flag(module, pem, tmp_path):
    _runtime_log(tmp_path, module)
    r = _start(module, tmp_path,
               **_RUNTIME_ENVS[module](pem, MCC_AUDIT_INTEGRITY_ALLOW_EMPTY_BOOTSTRAP=""))
    assert "STARTED" in r.stdout, r.stderr[-2000:]


@pytest.mark.parametrize("module", ["main", "egress_proxy.app"])
def test_runtime_refuses_a_rewritten_audit_record(module, pem, tmp_path):
    """Before: a same-length rewrite in the middle of the chain left the head
    intact, and both services kept issuing / executing on top of it."""
    path = _runtime_log(tmp_path, module)
    lines = path.read_text().splitlines(keepends=True)
    lines[1] = lines[1].replace('"i": 1', '"i": 7')          # same length
    path.write_text("".join(lines))
    for bootstrap in ("", "1"):
        r = _start(module, tmp_path,
                   **_RUNTIME_ENVS[module](pem, MCC_AUDIT_INTEGRITY_ALLOW_EMPTY_BOOTSTRAP=bootstrap))
        assert r.returncode != 0 and "STARTED" not in r.stdout
        assert "did not report HEALTHY" in r.stderr


@pytest.mark.parametrize("module", ["main", "egress_proxy.app"])
def test_runtime_refuses_a_missing_audit_log_unless_bootstrap_is_explicit(module, pem, tmp_path):
    r = _start(module, tmp_path,
               **_RUNTIME_ENVS[module](pem, MCC_AUDIT_INTEGRITY_ALLOW_EMPTY_BOOTSTRAP=""))
    assert r.returncode != 0 and "MCC_AUDIT_INTEGRITY_ALLOW_EMPTY_BOOTSTRAP" in r.stderr


@pytest.mark.parametrize("module", ["main", "egress_proxy.app"])
def test_runtime_cannot_switch_audit_integrity_off_in_enforcement(module, pem, tmp_path):
    r = _start(module, tmp_path, **_RUNTIME_ENVS[module](pem, MCC_REQUIRE_AUDIT_INTEGRITY="0"))
    assert r.returncode != 0 and "MCC_REQUIRE_AUDIT_INTEGRITY is off" in r.stderr


def test_reference_mode_keeps_audit_integrity_optional(tmp_path):
    path = _gateway_log(tmp_path)
    path.write_text(path.read_text().replace('"i": 0', '"i": 7'))
    assert "STARTED" in _start("gateway.app", tmp_path).stdout
    r = _start("gateway.app", tmp_path, MCC_REQUIRE_AUDIT_INTEGRITY="1")
    assert r.returncode != 0 and "did not report HEALTHY" in r.stderr


# ---- main.py signs with a configured key and an approved policy, in any mode ----

DEV_KEY = {"MCC_ALLOW_EPHEMERAL_SIGNING_KEY": "true"}


def test_main_does_not_invent_a_signing_key(pem, tmp_path):
    """Before: started with a warning and signed with a throwaway key."""
    r = _start("main", tmp_path)
    assert r.returncode != 0 and "STARTED" not in r.stdout
    assert "MCC_SIGNING_KEY_PATH is not set" in r.stderr
    assert "STARTED" in _start("main", tmp_path, MCC_SIGNING_KEY_PATH=pem).stdout


def test_a_configured_key_that_cannot_be_read_is_not_replaced(tmp_path):
    r = _start("main", tmp_path, MCC_SIGNING_KEY_PATH=str(tmp_path / "missing.pem"), **DEV_KEY)
    assert r.returncode != 0 and "STARTED" not in r.stdout


def test_main_refuses_a_policy_file_other_than_the_approved_one(pem, tmp_path):
    """Before: a swapped file was hashed and its hash signed into every token."""
    swapped = tmp_path / "mcc.rego"
    swapped.write_text((ROOT / "policies" / "mcc.rego").read_text() + "\n# changed\n")
    env = _main_env(pem, MCC_POLICY_BUNDLE_PATH=str(swapped))
    for mode in ("enforcement", "reference"):
        r = _start("main", tmp_path, **{**env, "MCC_DEPLOYMENT_MODE": mode})
        assert r.returncode != 0 and "PolicyBundleError" in r.stderr, mode
    changed = PolicyBundle.from_file(str(swapped)).policy_hash
    assert "STARTED" in _start("main", tmp_path, **{**env, "MCC_POLICY_EXPECTED_HASH": changed}).stdout


# ---- legacy isolation modes ----

IDENTITY_LEGACY = {"MCC_AGENT_IDENTITY_MODE": "legacy-shared-key"}
TENANT_LEGACY = {"MCC_MANDATE_TENANT_MODE": "legacy-unscoped"}


@pytest.mark.parametrize("module,env,legacy", [
    ("gateway.app", _gateway_env, IDENTITY_LEGACY),
    ("gateway.app", _gateway_env, TENANT_LEGACY),
    ("main", _main_env, IDENTITY_LEGACY),
    ("egress_proxy.app", _egress_env, IDENTITY_LEGACY),
])
def test_legacy_isolation_modes_refuse_enforcement_startup(module, env, legacy, pem, tmp_path):
    r = _start(module, tmp_path, **env(pem, **legacy))
    assert r.returncode != 0 and "STARTED" not in r.stdout
    assert "EnforcementConfigError" in r.stderr and next(iter(legacy)) in r.stderr


@pytest.mark.parametrize("module", ["gateway.app", "main", "egress_proxy.app"])
def test_legacy_isolation_modes_still_work_in_reference_mode(module, tmp_path):
    r = _start(module, tmp_path, **DEV_KEY, **IDENTITY_LEGACY, **TENANT_LEGACY)
    assert "STARTED" in r.stdout, r.stderr[-2000:]


def test_the_shared_identity_selector_refuses_for_every_other_service():
    """The quorum, the pilot execution API, and the proposal
    transport all select their mode through this one function."""
    from mcc_core.agent_identity import agent_identity_mode_from_env

    enforcement = {"MCC_DEPLOYMENT_MODE": "enforcement"}
    assert agent_identity_mode_from_env(enforcement) == "strict"
    assert agent_identity_mode_from_env(IDENTITY_LEGACY) == "legacy-shared-key"
    with pytest.raises(EnforcementConfigError):
        agent_identity_mode_from_env({**enforcement, **IDENTITY_LEGACY})


@pytest.mark.parametrize("kw", [{"agent_identity_mode": "legacy-shared-key"},
                                {"mandate_tenant_mode": "legacy-unscoped"}])
def test_a_legacy_mode_passed_in_process_is_refused_in_enforcement(monkeypatch, kw):
    from gateway.governance_service import GovernanceService
    from gateway.trust import TrustSet
    from mcc_core import InMemoryRevocationRegistry

    args = dict(engine=None, coordinator=None, trust_set=TrustSet(), approvals=None,
                revocation_registry=InMemoryRevocationRegistry(), **kw)
    monkeypatch.delenv("MCC_DEPLOYMENT_MODE", raising=False)
    assert GovernanceService(**args) is not None
    monkeypatch.setenv("MCC_DEPLOYMENT_MODE", "enforcement")
    with pytest.raises(EnforcementConfigError):
        GovernanceService(**args)


# ---- request-level mode ----

@pytest.mark.parametrize("enforcement,expected", [(True, True), (False, False)])
def test_a_request_cannot_switch_enforcement_off(monkeypatch, enforcement, expected):
    import gateway.app as gw

    monkeypatch.setattr(gw, "ENFORCEMENT", enforcement)
    monkeypatch.setattr(gw.gateway, "audit", AuditLog(
        str(Path(tempfile.mkdtemp(prefix="mcc-enf-")) / "a.jsonl")))
    out = gw.gateway.evaluate(gw.EvaluateRequest(
        identity="agent/ops-bot", action="delete_database", mode="observe"))
    assert out.decision.value == "DENY"
    assert out.enforce is expected
    assert out.mode == ("inline" if expected else "observe")


def test_builder_uses_the_env_it_is_given():
    from gateway.governance_api import build_governance_service

    key = SigningKey.generate("k")
    engine = DecisionEngine(signing_key=key, issuer="mcc", audience="g", policy_id="p",
                            policy_hash="sha256:p", token_ttl_seconds=60)
    audit = AuditLog(str(Path(tempfile.mkdtemp(prefix="mcc-enf-")) / "a.jsonl"))
    kw = dict(engine=engine, signing_key=key, audit=audit, policy_hash="sha256:p",
              token_audience="g")
    with pytest.raises(EnforcementConfigError):
        build_governance_service(env={"MCC_DEPLOYMENT_MODE": "enforcement"}, **kw)
    assert build_governance_service(env={}, **kw) is not None
