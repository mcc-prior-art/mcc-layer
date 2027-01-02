"""Identity checks on every request must not slow down with the number of
registered agents.

Before (measured in docs/MILLION_IDENTITY_BENCHMARK.md and reproduced by the
non-vacuity run): ``has_credential``, ``is_registered_principal``,
``authenticate`` and ``resolve`` each scanned every entry -- about 0.6 ms with
10k agents, about 60 ms with 1M, i.e. 100x the agents = 100x slower. Now each
is a dictionary/set lookup built once when the registry loads.
"""

import statistics
import time

import pytest

from mcc_core.agent_identity import AgentCredentialRegistry, hash_agent_key

SMALL, LARGE = 2_000, 200_000


def _registry(n):
    return AgentCredentialRegistry([
        {"credential_id": f"cred-{i}", "tenant_id": f"t{i % 7}", "principal_id": f"agent/{i}",
         "key_sha256": hash_agent_key(f"key-{i}"), "status": "revoked" if i % 10 == 0 else "active"}
        for i in range(n)])


@pytest.fixture(scope="module")
def registries():
    return _registry(SMALL), _registry(LARGE)


def _median_seconds(fn, reps=400):
    samples = []
    for _ in range(7):
        t = time.perf_counter()
        for _ in range(reps):
            fn()
        samples.append((time.perf_counter() - t) / reps)
    return statistics.median(samples)


def _checks(reg, n):
    last = n - 1            # the worst position for a scan
    return {
        "has_credential": lambda: reg.has_credential(f"cred-{last}"),
        "is_registered_principal": lambda: reg.is_registered_principal(
            f"agent/{last}", tenant_id=f"t{last % 7}"),
        "authenticate": lambda: reg.authenticate(f"key-{last}"),
        "resolve": lambda: reg.resolve(f"key-{last}", tenant_id=f"t{last % 7}"),
        "unknown": lambda: reg.authenticate("no-such-key"),
    }


@pytest.mark.parametrize("name", ["has_credential", "is_registered_principal", "authenticate",
                                  "resolve", "unknown"])
def test_lookup_time_does_not_grow_with_registry_size(registries, name):
    small, large = registries
    t_small = _median_seconds(_checks(small, SMALL)[name])
    t_large = _median_seconds(_checks(large, LARGE)[name])
    # 100x the agents. A scan would be ~100x slower; allow 3x for noise.
    assert t_large < 3 * t_small + 2e-6, (name, t_small, t_large)
    assert t_large < 1e-4, (name, t_large)          # well under 0.1 ms per check


def test_answers_are_unchanged(registries):
    _, reg = registries
    assert reg.has_credential("cred-5") and not reg.has_credential("cred-x")
    assert not reg.has_credential(None)
    assert reg.is_registered_principal("agent/5", tenant_id="t5")
    assert not reg.is_registered_principal("agent/5", tenant_id="t4")       # other tenant
    assert reg.is_registered_principal("agent/10", tenant_id="t3")          # revoked still counts
    assert not reg.is_registered_principal(5, tenant_id="t5")
    assert not reg.is_registered_principal("agent/5", tenant_id=None)
    ok = reg.authenticate("key-5")
    assert ok.error is None and (ok.agent.tenant_id, ok.agent.principal_id, ok.agent.credential_id) \
        == ("t5", "agent/5", "cred-5")
    assert reg.authenticate("key-10").error == "AGENT_CREDENTIAL_REVOKED"
    assert reg.authenticate("nope").error == "AGENT_CREDENTIAL_UNKNOWN"
    assert reg.authenticate("").error == "AGENT_CREDENTIAL_MISSING"
    assert reg.authenticate(None).error == "AGENT_CREDENTIAL_MISSING"
    assert reg.resolve("key-5", tenant_id="t5").agent.principal_id == "agent/5"
    assert reg.resolve("key-5", tenant_id="t4").error == "AGENT_CREDENTIAL_WRONG_TENANT"
    assert reg.resolve("key-10", tenant_id="t3").error == "AGENT_CREDENTIAL_REVOKED"
    assert reg.principals_in_multiple_tenants() == []
    multi = AgentCredentialRegistry([
        {"credential_id": "a", "tenant_id": "t1", "principal_id": "p", "key_sha256": hash_agent_key("k1"),
         "status": "active"},
        {"credential_id": "b", "tenant_id": "t2", "principal_id": "p", "key_sha256": hash_agent_key("k2"),
         "status": "active"}])
    assert multi.principals_in_multiple_tenants() == ["p"]


def test_no_per_request_check_enumerates_the_registry(monkeypatch):
    """Deterministic guard (no timing): after loading, no per-request check
    may walk the entries. Idea from an external review patch."""
    from mcc_core import SigningKey
    entries = []
    for status in ("active", "revoked"):
        common = dict(tenant_id="tenant", principal_id=f"agent/{status}", status=status)
        entries.append(dict(common, credential_id="signed-" + status,
                            public_key=SigningKey.generate(status).public_key_b64()))
        entries.append(dict(common, credential_id="bearer-" + status,
                            key_sha256=hash_agent_key("key-" + status)))
    reg = AgentCredentialRegistry(entries)

    def boom(*a, **k):
        raise AssertionError("per-request check enumerated the registry")
    monkeypatch.setattr(reg, "_entries", boom)
    monkeypatch.setattr(reg, "_by_hash", _NoIteration(reg._by_hash))
    for row in entries:
        assert reg.has_credential(row["credential_id"])
    assert not reg.has_credential("missing")
    assert reg.is_registered_principal("agent/active", tenant_id="tenant")
    assert reg.authenticate("key-active").agent is not None
    assert reg.authenticate("key-revoked").agent is None
    assert reg.resolve("key-active", tenant_id="tenant").agent is not None
    assert reg.resolve_credential_id("signed-revoked").agent is None
    assert reg.principals_in_multiple_tenants() == []


class _NoIteration(dict):
    def __iter__(self):
        raise AssertionError("per-request check iterated the key hashes")

    def items(self):
        raise AssertionError("per-request check iterated the key hashes")

    def values(self):
        raise AssertionError("per-request check iterated the key hashes")


# ---- registry versions: complete or absent, read-only, no stale grants ----

def _rows(n, over=None):
    over = over or {}
    return [{"credential_id": f"c{i}", "tenant_id": "t", "principal_id": f"agent/{i}",
             "key_sha256": hash_agent_key(f"k{i}"), "status": "active", **over.get(i, {})}
            for i in range(n)]


def test_a_refused_version_leaves_no_object():
    rows = _rows(1000)
    rows[999]["credential_id"] = "c0"           # duplicate at the very end
    with pytest.raises(Exception, match="duplicate credential_id"):
        AgentCredentialRegistry(rows)
    rows = _rows(1000)
    rows[999]["key_sha256"] = rows[0]["key_sha256"]
    with pytest.raises(Exception, match="duplicate key_sha256"):
        AgentCredentialRegistry(rows)


def test_indexes_are_read_only_after_loading():
    reg = AgentCredentialRegistry(_rows(3))
    with pytest.raises(TypeError):
        reg._by_hash["x"] = None
    with pytest.raises(TypeError):
        reg._signers["x"] = None
    with pytest.raises(AttributeError):
        reg._ids.add("x")
    with pytest.raises(AttributeError):
        reg._tenant_principals.add(("t", "agent/x"))


def test_indexes_agree_with_the_entries():
    rng = __import__("random").Random(7)
    rows = _rows(500)
    for r in rows:
        r["tenant_id"] = f"t{rng.randrange(5)}"
        r["status"] = rng.choice(["active", "revoked"])
    reg = AgentCredentialRegistry(rows)
    for r in rows:
        assert reg.has_credential(r["credential_id"])
        assert reg.is_registered_principal(r["principal_id"], tenant_id=r["tenant_id"])
        res = reg.authenticate("k" + r["credential_id"][1:])
        assert (res.agent is not None) == (r["status"] == "active")
        other = f"t{(int(r['tenant_id'][1:]) + 1) % 5}"
        assert not reg.is_registered_principal(r["principal_id"], tenant_id=other)
        assert reg.resolve("k" + r["credential_id"][1:], tenant_id=other).agent is None


def test_a_new_version_does_not_inherit_grants_from_the_old_one():
    v1 = AgentCredentialRegistry(_rows(3))
    v2 = AgentCredentialRegistry(_rows(3, {1: {"status": "revoked"}})[:2])   # c2 removed, c1 revoked
    assert v1.authenticate("k1").agent is not None          # the old object is unchanged...
    assert v2.authenticate("k1").error == "AGENT_CREDENTIAL_REVOKED"   # ...and shares nothing
    assert v2.authenticate("k2").error == "AGENT_CREDENTIAL_UNKNOWN"
    assert not v2.has_credential("c2")
    assert not v2.is_registered_principal("agent/2", tenant_id="t")


# ---- startup loading: large registries leave the cyclic collector ----------

def test_large_registry_loaded_from_file_is_frozen(tmp_path, monkeypatch):
    import gc
    import json as _json
    from mcc_core import agent_identity as ai
    calls = []
    monkeypatch.setattr(gc, "freeze", lambda: calls.append("freeze"))
    monkeypatch.setattr(ai, "GC_FREEZE_MIN_ENTRIES", 50)
    small, large = tmp_path / "small.json", tmp_path / "large.json"
    small.write_text(_json.dumps({"agents": _rows(10)}))
    large.write_text(_json.dumps({"agents": _rows(60)}))
    AgentCredentialRegistry.from_file(str(small), env={})
    assert calls == []
    reg = AgentCredentialRegistry.from_file(str(large), env={})
    assert calls == ["freeze"] and len(reg) == 60
    AgentCredentialRegistry(_rows(60))            # a plain object is never frozen
    assert calls == ["freeze"]
