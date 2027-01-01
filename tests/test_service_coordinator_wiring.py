"""Every service builds its EnforcementCoordinator with all of its protections.

The last three gaps closed on 2027-01-01 (audit integrity on main.py and the
egress proxy, tenant-bound consensus there, the credential re-check before
dispatch, including the Pilot Execution API) were all one kind of bug: a
service built its coordinator without one of the optional protections the
gateway already had. Each protection is opt-in on the coordinator (default
None/False) for library callers and tests, so forgetting it is silent.

This guard has two parts:

1. **Inventory (static).** The set of service modules that construct an
   ``EnforcementCoordinator`` is pinned. A new service coordinator fails here
   until it is added to the wiring matrix below, with each protection either
   checked or exempted with a reason.
2. **Wiring matrix (runtime).** Each service is actually built the way it runs
   and its coordinator is inspected: audit-integrity monitor (when the
   deployment requires it), tenant-bound consensus evidence, and the
   credential revocation list the auth middleware uses.
"""
from __future__ import annotations

import ast
import os
import tempfile
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parent.parent

INTEGRITY_ENV = {"MCC_REQUIRE_AUDIT_INTEGRITY": "1",
                 "MCC_AUDIT_INTEGRITY_ALLOW_EMPTY_BOOTSTRAP": "1"}

# Service code: what runs in a deployment (not tests, demos, benchmarks or
# smoke scripts, which build throwaway coordinators on purpose).
SERVICE_ROOTS = ("gateway", "egress_proxy", "src", "main.py", "examples/governed_agent",
                 "pilot", "pilot_notify", "clinic_service")

# module -> what this file checks for it. Add a new service here.
SERVICE_COORDINATORS = {
    "gateway/governance_api.py": "gateway (build_governance_service)",
    "examples/governed_agent/mcc_client.py": "egress proxy (GovernedMCCClient)",
    "main.py": "main.py (GovernancePipeline)",
    "gateway/proposal_execution_stack.py": "Pilot Execution API",
}

# Protections a service does not need, and why. Anything not listed is checked.
EXEMPT = {
    ("main.py", "credential_revocations"):
        "main.py's coordinator dispatches nothing: it releases a token, which is "
        "checked where it is executed",
    ("gateway/proposal_execution_stack.py", "bind_consensus_tenant"):
        "no consensus on this path (require_consensus is off; no votes or challenges)",
    ("gateway/proposal_execution_stack.py", "integrity_monitor"):
        "reference composition only (in-memory registries, audit log in a temp dir; "
        "docs/PILOT_EXECUTION_API.md section 12): a deployment must add the monitor "
        "before it is run against real upstreams",
}


def _constructs_coordinator(path: Path) -> bool:
    try:
        tree = ast.parse(path.read_text(encoding="utf-8"))
    except (SyntaxError, UnicodeDecodeError):
        return False
    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            f = node.func
            name = f.id if isinstance(f, ast.Name) else f.attr if isinstance(f, ast.Attribute) else None
            if name == "EnforcementCoordinator":
                return True
    return False


def test_inventory_of_service_coordinators_is_pinned():
    found = set()
    for root in SERVICE_ROOTS:
        p = REPO / root
        files = [p] if p.is_file() else sorted(p.rglob("*.py"))
        for f in files:
            rel = f.relative_to(REPO).as_posix()
            if rel == "src/mcc_core/coordinator.py":
                continue
            if _constructs_coordinator(f):
                found.add(rel)
    new = found - set(SERVICE_COORDINATORS)
    assert not new, (
        f"{sorted(new)} build an EnforcementCoordinator in service code. Add each to "
        "SERVICE_COORDINATORS and to the wiring matrix in this file (integrity_monitor, "
        "bind_consensus_tenant, credential_revocations -- or an EXEMPT entry with a reason)")
    assert found == set(SERVICE_COORDINATORS), sorted(set(SERVICE_COORDINATORS) - found)


def _check(module: str, coordinator, *, integrity=None, revocations=None) -> None:
    """Assert each protection, unless EXEMPT names it for ``module``."""
    if (module, "integrity_monitor") not in EXEMPT:
        assert coordinator.integrity_monitor is not None, f"{module}: no integrity monitor"
        if integrity is not None:
            assert coordinator.integrity_monitor is integrity, f"{module}: another monitor"
    if (module, "bind_consensus_tenant") not in EXEMPT:
        assert coordinator.bind_consensus_tenant is True, f"{module}: consensus not tenant-bound"
    if (module, "credential_revocations") not in EXEMPT:
        assert revocations is not None, f"{module}: test did not find the auth middleware's list"
        assert coordinator.credential_revocations is revocations, (
            f"{module}: the coordinator does not re-check the credential against the "
            "auth middleware's revocation list before dispatch")


def test_exemptions_name_known_services_and_protections():
    for module, protection in EXEMPT:
        assert module in SERVICE_COORDINATORS
        assert protection in {"integrity_monitor", "bind_consensus_tenant", "credential_revocations"}


# ---------------------------------------------------------------- gateway

def test_gateway_coordinator_has_every_protection():
    from tests._notify_harness import NotifyPilotHarness
    h = NotifyPilotHarness(env={"MCC_REQUIRE_CONSENSUS": "1", "MCC_REQUIRE_CHALLENGE": "1",
                                **INTEGRITY_ENV})
    try:
        _check("gateway/governance_api.py", h.service.coordinator,
               integrity=h.service.integrity_monitor,
               revocations=h.app.state.mcc_agent_revocations)
    finally:
        h.close()


# ---------------------------------------------------------------- egress proxy

def test_egress_proxy_coordinator_has_every_protection():
    from tests._egress_harness import EgressHarness
    hz = EgressHarness(require_consensus=True, env=dict(INTEGRITY_ENV))
    rt = hz.app.state.egress_service.rt
    assert rt.client.integrity_monitor is rt.integrity_monitor       # issuance boundary too
    _check("examples/governed_agent/mcc_client.py", rt.client.coordinator,
           integrity=rt.integrity_monitor, revocations=hz.app.state.mcc_agent_revocations)


# ---------------------------------------------------------------- main.py

def test_main_governance_pipeline_coordinator_has_every_protection():
    import main
    from mcc_core import DecisionEngine, SigningKey
    from mcc_core.audit import AuditLog
    key = SigningKey.generate("wiring-test")
    engine = DecisionEngine(signing_key=key, issuer="t", audience="t", policy_id="p",
                            policy_hash="sha256:p", token_ttl_seconds=60)
    monitor = object()
    pipeline = main.GovernancePipeline(
        signing_key=key, engine=engine,
        audit=AuditLog(str(Path(tempfile.mkdtemp()) / "audit.jsonl")),
        trusted_evaluators={"e": key.public_key()}, threshold=1, audience="t",
        challenge_ttl=60, registries=main._build_governance_registries("memory", {}),
        integrity_monitor=monitor)
    _check("main.py", pipeline.coordinator, integrity=monitor)


def test_main_builds_the_monitor_it_passes_on_when_integrity_is_required(monkeypatch, tmp_path):
    """The pipeline above only passes the monitor on; MCC builds it from the
    environment (the same call the enforcement startup tests cover)."""
    import main
    from mcc_core.audit import AuditLog
    for k, v in INTEGRITY_ENV.items():
        monkeypatch.setenv(k, v)
    monkeypatch.setenv("MCC_AUDIT_INTEGRITY_BACKEND", "memory")
    audit = AuditLog(str(tmp_path / "main-audit.jsonl"))
    from mcc_core.audit_integrity import required_integrity_monitor
    assert required_integrity_monitor(os.environ, audit, service="main.py",
                                      log_name="main") is not None


# ---------------------------------------------------------------- Pilot Execution API

def test_pilot_execution_api_coordinator_has_every_protection():
    from fastapi import FastAPI

    from examples.external_pilot.actuator.demo_actuator import build_demo_actuator
    from examples.external_pilot.scenarios import ACTION, TENANTS_AUTHORITY
    from gateway.proposal_execution_api import mount_proposal_execution_routes
    from gateway.proposal_execution_stack import build_proposal_execution_stack
    from mcc_core import InMemoryIdempotencyRegistry, InMemoryNonceRegistry
    from mcc_core.agent_identity import AgentCredentialRegistry
    from mcc_proposal import InMemoryProposalRegistry
    upstream, _ = build_demo_actuator()
    stack = build_proposal_execution_stack(
        proposals=InMemoryProposalRegistry(), idempotency=InMemoryIdempotencyRegistry(),
        nonces=InMemoryNonceRegistry(), tenants=TENANTS_AUTHORITY, action=ACTION,
        upstream=upstream, audit_log_path=str(Path(tempfile.mkdtemp()) / "audit.jsonl"))
    app = FastAPI()
    reg = AgentCredentialRegistry.from_key_map({"k": (next(iter(TENANTS_AUTHORITY)), "agent/a")})
    mount_proposal_execution_routes(app, stack.service, agent_credentials=reg)
    _check("gateway/proposal_execution_stack.py", stack.coordinator,
           revocations=app.state.mcc_agent_revocations)


# ---------------------------------------------------------------- the guard bites

@pytest.mark.parametrize("protection", ["integrity_monitor", "bind_consensus_tenant",
                                        "credential_revocations"])
def test_check_fails_when_a_protection_is_missing(protection):
    """Non-vacuity: a coordinator missing any one protection fails the check."""
    class Coord:
        integrity_monitor = object()
        bind_consensus_tenant = True
        credential_revocations = object()
    c = Coord()
    revs = c.credential_revocations
    setattr(c, protection, False if protection == "bind_consensus_tenant" else None)
    with pytest.raises(AssertionError):
        _check("gateway/governance_api.py", c, revocations=revs)
