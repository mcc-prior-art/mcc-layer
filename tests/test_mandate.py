"""Signed, revocable mandate tests.

Negative coverage: forged, expired, not-yet-valid, untrusted, malformed, wrong
subject, wrong resource, scope widening, revoked, unavailable revocation
backend, stale authority, policy drift. Plus the happy path and token binding.
"""

import asyncio

import pytest

from mcc_core import (
    DecisionEngine,
    InMemoryRevocationRegistry,
    MandateVerifier,
    RedisRevocationRegistry,
    RevocationConfigError,
    RevocationStatus,
    SigningKey,
    issue_mandate,
    revocation_registry_from_env,
)

run = asyncio.run
NOW = 1_780_000_000


def issuer():
    return SigningKey.generate("issuer-key-1")


def trusted(key):
    return {key.kid: key.public_key()}


def make_mandate(key, **over):
    kw = dict(
        issuer="axlogiq/pilot", subject="agent/payments-bot",
        action_scope=["send_payment", "pay_*"], resource_scope=["acct-1", "acct-2"],
        constraints={"max_amount": 5000}, not_before=NOW - 10, not_after=NOW + 3600,
        issued_at=NOW, revocation_required=False, policy_hash=None,
    )
    kw.update(over)
    return issue_mandate(key, **kw)


def verifier(key, revocation=None):
    return MandateVerifier(trusted_keys=trusted(key), revocation_registry=revocation)


# ---- Happy path ----

def test_valid_mandate_verifies():
    key = issuer()
    m = make_mandate(key)
    res = run(verifier(key).verify(m, subject="agent/payments-bot", action="send_payment",
                                   resource="acct-1", now=NOW))
    assert res.ok
    assert res.constraints == {"max_amount": 5000}
    assert res.mandate_id == m["mandate_id"]


# ---- Signature / trust ----

def test_forged_mandate_rejected():
    key = issuer()
    m = make_mandate(key)
    m["constraints"] = {"max_amount": 10 ** 9}  # tamper after signing
    res = run(verifier(key).verify(m, subject="agent/payments-bot", action="send_payment",
                                   resource="acct-1", now=NOW))
    assert not res.ok
    assert "INVALID_MANDATE_SIGNATURE" in res.reason


def test_untrusted_issuer_rejected():
    key = issuer()
    other = SigningKey.generate("rogue-issuer-key")  # a kid the verifier does not trust
    m = make_mandate(other)  # signed by an untrusted issuer
    res = run(verifier(key).verify(m, subject="agent/payments-bot", action="send_payment",
                                   resource="acct-1", now=NOW))
    assert not res.ok
    assert "UNTRUSTED_ISSUER" in res.reason


def test_malformed_mandate_rejected():
    key = issuer()
    m = make_mandate(key)
    del m["sig"]  # not even a signature
    res = run(verifier(key).verify(m, subject="agent/payments-bot", action="send_payment",
                                   resource="acct-1", now=NOW))
    assert not res.ok


# ---- Validity window ----

def test_expired_mandate_rejected():
    key = issuer()
    m = make_mandate(key, not_after=NOW - 1)
    res = run(verifier(key).verify(m, subject="agent/payments-bot", action="send_payment",
                                   resource="acct-1", now=NOW))
    assert not res.ok
    assert "EXPIRED" in res.reason


def test_not_yet_valid_mandate_rejected():
    key = issuer()
    m = make_mandate(key, not_before=NOW + 100)
    res = run(verifier(key).verify(m, subject="agent/payments-bot", action="send_payment",
                                   resource="acct-1", now=NOW))
    assert not res.ok
    assert "NOT_YET_VALID" in res.reason


# ---- Substitution / scope ----

def test_wrong_subject_rejected():
    key = issuer()
    m = make_mandate(key, subject="agent/payments-bot")
    res = run(verifier(key).verify(m, subject="agent/attacker", action="send_payment",
                                   resource="acct-1", now=NOW))
    assert not res.ok
    assert "SUBJECT_MISMATCH" in res.reason


def test_scope_widening_rejected():
    key = issuer()
    m = make_mandate(key, action_scope=["send_payment"])
    res = run(verifier(key).verify(m, subject="agent/payments-bot", action="delete_database",
                                   resource="acct-1", now=NOW))
    assert not res.ok
    assert "ACTION_SCOPE_MISMATCH" in res.reason


def test_wrong_resource_rejected():
    key = issuer()
    m = make_mandate(key, resource_scope=["acct-1"])
    res = run(verifier(key).verify(m, subject="agent/payments-bot", action="send_payment",
                                   resource="acct-EVIL", now=NOW))
    assert not res.ok
    assert "RESOURCE_SCOPE_MISMATCH" in res.reason


def test_policy_binding_mismatch_rejected():
    key = issuer()
    m = make_mandate(key, policy_hash="sha256:policyA")
    res = run(verifier(key).verify(m, subject="agent/payments-bot", action="send_payment",
                                   resource="acct-1", now=NOW, policy_hash="sha256:policyB"))
    assert not res.ok
    assert "POLICY_BINDING_MISMATCH" in res.reason


# ---- Revocation ----

def test_revoked_mandate_rejected():
    key = issuer()
    revocation = InMemoryRevocationRegistry()
    m = make_mandate(key, revocation_required=True)
    run(revocation.revoke(m["mandate_id"]))
    res = run(verifier(key, revocation).verify(m, subject="agent/payments-bot",
                                               action="send_payment", resource="acct-1", now=NOW))
    assert not res.ok
    assert "REVOKED" in res.reason


def test_revocation_required_but_no_service_fails_closed():
    key = issuer()
    m = make_mandate(key, revocation_required=True)
    res = run(verifier(key, None).verify(m, subject="agent/payments-bot",
                                         action="send_payment", resource="acct-1", now=NOW))
    assert not res.ok
    assert "REVOCATION_REQUIRED" in res.reason


def test_revocation_backend_unavailable_fails_closed():
    key = issuer()

    class DownRedis:
        async def sismember(self, *a, **k):
            raise ConnectionError("down")
        async def sadd(self, *a, **k):
            raise ConnectionError("down")

    revocation = RedisRevocationRegistry(DownRedis())
    m = make_mandate(key, revocation_required=True)
    res = run(verifier(key, revocation).verify(m, subject="agent/payments-bot",
                                               action="send_payment", resource="acct-1", now=NOW))
    assert not res.ok
    assert "REVOCATION_UNAVAILABLE" in res.reason


def test_active_mandate_passes_revocation():
    key = issuer()
    revocation = InMemoryRevocationRegistry()
    m = make_mandate(key, revocation_required=True)
    res = run(verifier(key, revocation).verify(m, subject="agent/payments-bot",
                                               action="send_payment", resource="acct-1", now=NOW))
    assert res.ok


# ---- Token binding ----

def test_verified_mandate_binds_into_decision_token():
    key = issuer()
    m = make_mandate(key)
    res = run(verifier(key).verify(m, subject="agent/payments-bot", action="send_payment",
                                   resource="acct-1", now=NOW))
    assert res.ok
    engine = DecisionEngine(signing_key=SigningKey.generate("dk"), issuer="mcc",
                            audience="gate", policy_id="p", policy_hash="sha256:p")
    token = engine.issue_token(verdict="ALLOW", subject="agent/payments-bot",
                               action="send_payment", payload={"amount": 100},
                               mandate_id=res.mandate_id, now=NOW)
    assert token["mandate_id"] == m["mandate_id"]


# ---- Factory ----

def test_revocation_factory_defaults_memory():
    assert isinstance(revocation_registry_from_env({}), InMemoryRevocationRegistry)


def test_revocation_factory_redis_requires_url():
    with pytest.raises(RevocationConfigError):
        revocation_registry_from_env({"MCC_REVOCATION_BACKEND": "redis"})


def test_revocation_status_enum_values():
    assert RevocationStatus.ACTIVE.value == "ACTIVE"
    assert RevocationStatus.REVOKED.value == "REVOKED"


# ---- Durable revocation state under MCC_DEPLOYMENT_MODE=enforcement ----
#
# Redis is doubled in-process (no server needed) for the fast/offline proofs
# below, exactly matching tests/test_nonce.py's convention. The real-server
# multi-instance proof already exists and is unaffected by this fix:
# scripts/redis_mandate_smoke.py (run by the nonce-redis-smoke CI job) revokes
# a mandate through one RedisRevocationRegistry instance and confirms a
# SEPARATE instance sharing the same Redis observes it immediately.

class FakeRedisSet:
    """Minimal ``sadd``/``sismember`` double, shareable across registries --
    the set-based equivalent of test_nonce.py's ``FakeRedis``."""

    def __init__(self):
        self.members = set()

    async def sadd(self, key, value):
        self.members.add(value)
        return 1

    async def sismember(self, key, value):
        return value in self.members


def test_a_restart_durability_revoked_mandate_stays_revoked():
    """A: create revocation state, recreate the registry object (simulating a
    process restart) against the SAME backend, verify the authority remains
    revoked."""
    key = issuer()
    backend = FakeRedisSet()  # the persistent store surviving the "restart"
    m = make_mandate(key, revocation_required=True)

    registry_before = RedisRevocationRegistry(backend)
    run(registry_before.revoke(m["mandate_id"]))
    result_before = run(verifier(key, registry_before).verify(
        m, subject="agent/payments-bot", action="send_payment", resource="acct-1", now=NOW))
    assert not result_before.ok
    assert "REVOKED" in result_before.reason

    # Simulated restart: an entirely new registry object, same backend.
    del registry_before
    registry_after = RedisRevocationRegistry(backend)
    result_after = run(verifier(key, registry_after).verify(
        m, subject="agent/payments-bot", action="send_payment", resource="acct-1", now=NOW))
    assert not result_after.ok
    assert "REVOKED" in result_after.reason


def test_b_multi_instance_consistency_offline_double():
    """B: instance A revokes, instance B (sharing the same backend) observes
    the revocation immediately -- the fast offline counterpart to the real
    Redis proof in scripts/redis_mandate_smoke.py."""
    key = issuer()
    backend = FakeRedisSet()
    m = make_mandate(key, revocation_required=True)

    registry_a = RedisRevocationRegistry(backend)
    registry_b = RedisRevocationRegistry(backend)

    before = run(verifier(key, registry_b).verify(
        m, subject="agent/payments-bot", action="send_payment", resource="acct-1", now=NOW))
    assert before.ok

    run(registry_a.revoke(m["mandate_id"]))  # revoke via instance A

    after = run(verifier(key, registry_b).verify(  # observe via instance B
        m, subject="agent/payments-bot", action="send_payment", resource="acct-1", now=NOW))
    assert not after.ok
    assert "REVOKED" in after.reason


def test_c_enforcement_mode_with_memory_backend_refuses_startup():
    """C: MCC_DEPLOYMENT_MODE=enforcement with no durable revocation config
    (default backend is memory) must fail at configuration/startup time, not
    silently instantiate an in-memory registry."""
    with pytest.raises(RevocationConfigError):
        revocation_registry_from_env({"MCC_DEPLOYMENT_MODE": "enforcement"})


def test_c_enforcement_mode_with_explicit_memory_backend_refuses_startup():
    with pytest.raises(RevocationConfigError):
        revocation_registry_from_env({
            "MCC_DEPLOYMENT_MODE": "enforcement",
            "MCC_REVOCATION_BACKEND": "memory",
        })


def test_d_enforcement_mode_with_redis_missing_url_refuses_startup():
    """D: enforcement mode + an invalid/incomplete durable backend
    configuration (redis selected, no MCC_REDIS_URL) must fail closed."""
    with pytest.raises(RevocationConfigError):
        revocation_registry_from_env({
            "MCC_DEPLOYMENT_MODE": "enforcement",
            "MCC_REVOCATION_BACKEND": "redis",
        })


def test_d_enforcement_mode_with_unknown_backend_refuses_startup():
    with pytest.raises(RevocationConfigError):
        revocation_registry_from_env({
            "MCC_DEPLOYMENT_MODE": "enforcement",
            "MCC_REVOCATION_BACKEND": "sqlite",
        })


def test_e_enforcement_mode_never_returns_in_memory_registry():
    """E: no permutation of a missing/invalid config lets enforcement mode
    fall back to InMemoryRevocationRegistry -- every one of these raises."""
    for env in (
        {"MCC_DEPLOYMENT_MODE": "enforcement"},
        {"MCC_DEPLOYMENT_MODE": "enforcement", "MCC_REVOCATION_BACKEND": "memory"},
        {"MCC_DEPLOYMENT_MODE": "enforcement", "MCC_REVOCATION_BACKEND": "redis"},
    ):
        with pytest.raises(RevocationConfigError):
            revocation_registry_from_env(env)

    # And a well-configured enforcement deployment gets a genuine
    # RedisRevocationRegistry -- never a silently substituted in-memory one.
    reg = revocation_registry_from_env({
        "MCC_DEPLOYMENT_MODE": "enforcement",
        "MCC_REVOCATION_BACKEND": "redis",
        "MCC_REDIS_URL": "redis://127.0.0.1:6379/0",
    })
    assert isinstance(reg, RedisRevocationRegistry)
    assert not isinstance(reg, InMemoryRevocationRegistry)


def test_f_valid_authority_verification_unchanged_with_durable_config():
    """F: normal, valid authority verification/execution behavior is
    unaffected when durable revocation configuration is valid -- an
    un-revoked mandate still verifies under a real (doubled) Redis-backed
    registry exactly as it does with the in-memory one."""
    key = issuer()
    backend = FakeRedisSet()
    registry = RedisRevocationRegistry(backend)
    m = make_mandate(key, revocation_required=True)
    result = run(verifier(key, registry).verify(
        m, subject="agent/payments-bot", action="send_payment", resource="acct-1", now=NOW))
    assert result.ok
    assert result.reason == "MANDATE_VERIFIED"


def test_r1_reference_mode_can_still_intentionally_use_memory():
    """Development/test modes retain the existing ephemeral behavior where
    enforcement semantics are not requested."""
    assert isinstance(
        revocation_registry_from_env({"MCC_DEPLOYMENT_MODE": "reference"}),
        InMemoryRevocationRegistry,
    )
    assert isinstance(revocation_registry_from_env({}), InMemoryRevocationRegistry)


# ---- MandateAuthority (verified mandate -> verdict) ----

from mcc_core import (  # noqa: E402
    ActuationStatus,
    AuditLog,
    EnforcementCoordinator,
    ExecutionGate,
    InMemoryIdempotencyRegistry,
    InMemoryNonceRegistry,
    InMemoryVelocityRegistry,
    MandateAuthority,
    Verdict,
)


def test_mandate_authority_allow_within_bounds():
    key = issuer()
    ma = MandateAuthority(verifier(key))
    d = run(ma.authorize(make_mandate(key), subject="agent/payments-bot",
                         action="send_payment", resource="acct-1",
                         context={"amount": 100}, now=NOW))
    assert d.verdict == Verdict.ALLOW
    assert d.mandate_id is not None


def test_mandate_authority_constrains_over_cap():
    key = issuer()
    ma = MandateAuthority(verifier(key))
    d = run(ma.authorize(make_mandate(key), subject="agent/payments-bot",
                         action="send_payment", resource="acct-1",
                         context={"amount": 99999}, now=NOW))
    assert d.verdict == Verdict.CONSTRAIN
    assert d.forward_context == {"amount": 5000}


def test_mandate_authority_denies_on_failed_verification():
    key = issuer()
    ma = MandateAuthority(verifier(key))
    d = run(ma.authorize(make_mandate(key, not_after=NOW - 1), subject="agent/payments-bot",
                         action="send_payment", resource="acct-1",
                         context={"amount": 100}, now=NOW))
    assert d.verdict == Verdict.DENY


# ---- Coordinator actuation-time revocation re-check ----

def _coordinator(tmp_path, revocation):
    key = SigningKey.generate("dk")
    engine = DecisionEngine(signing_key=key, issuer="mcc", audience="gate",
                            policy_id="p", policy_hash="sha256:p", token_ttl_seconds=60)
    gate = ExecutionGate(trusted_keys={key.kid: key.public_key()}, audience="gate",
                         nonce_registry=InMemoryNonceRegistry(), policy_hash="sha256:p")
    coord = EnforcementCoordinator(
        allow_caller_time=True, gate=gate, idempotency=InMemoryIdempotencyRegistry(),
        velocity=InMemoryVelocityRegistry(), audit=AuditLog(str(tmp_path / "a.jsonl")),
        revocation_registry=revocation,
    )
    return engine, coord


def test_coordinator_blocks_revoked_mandate_at_actuation(tmp_path):
    revocation = InMemoryRevocationRegistry()
    engine, coord = _coordinator(tmp_path, revocation)
    token = engine.issue_token(verdict="ALLOW", subject="s", action="act",
                               payload={"x": 1}, mandate_id="mdt-xyz",
                               idempotency_key="op-mdt-xyz", now=NOW, tenant_id="tenant-mdt-1")
    run(revocation.revoke("mdt-xyz"))  # revoked after issuance

    async def ex():
        return "ran"

    res = run(coord.enforce(token=token, action="act", payload={"x": 1}, executor=ex, now=NOW))
    assert res.status == ActuationStatus.BLOCKED
    assert "revoked" in res.reason.lower()


def test_coordinator_allows_active_mandate_at_actuation(tmp_path):
    revocation = InMemoryRevocationRegistry()
    engine, coord = _coordinator(tmp_path, revocation)
    token = engine.issue_token(verdict="ALLOW", subject="s", action="act",
                               payload={"x": 1}, mandate_id="mdt-ok",
                               idempotency_key="op-mdt-ok", now=NOW, tenant_id="tenant-mdt-1")
    ran = []

    async def ex():
        ran.append(1)
        return "ran"

    res = run(coord.enforce(token=token, action="act", payload={"x": 1}, executor=ex, now=NOW))
    assert res.status == ActuationStatus.EXECUTED
    assert ran == [1]
