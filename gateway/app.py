#!/usr/bin/env python3
"""MCC-Core Gateway — the gate as an HTTP service.

    The model proposes.
    MCC-Core decides.
    The gate enforces.
    The audit chain records.

This is the thin decision service an enforcement point calls:

    POST /evaluate  {identity, action, context}
                 -> {decision, reason, signature, audit_id, ...}

It wraps the existing runtime primitives — the authority model resolves a
verdict from mandates, the decision engine signs ALLOW/CONSTRAIN as Ed25519
tokens, and every evaluation is written to the append-only hash-chain audit
log *before* any authority is released.

Two modes:

* ``inline``  — the enforcement point must enforce the verdict (DENY blocks).
* ``observe`` — verdicts are computed and recorded but not enforced; the
                response carries ``enforce=false`` so a drop-in can be run in
                shadow before it is allowed to block real traffic.

Companion endpoints:

* ``GET /verify`` — recompute the audit hash chain and report integrity.
* ``GET /export`` — hand the signed log to an external auditor.

Fail-closed everywhere: no matched policy, no audit write, or no signed token
means DENY. No verified decision token — no execution.
"""

from __future__ import annotations

import hashlib
import secrets
import sys
import time
import uuid
from enum import Enum
from pathlib import Path
from typing import Any, Dict, List, Optional

from fastapi import Depends, FastAPI, Header, HTTPException, Query, Request, Response
from fastapi.responses import PlainTextResponse
from pydantic import BaseModel, ConfigDict, Field
from pydantic_settings import BaseSettings, SettingsConfigDict

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from mcc_core import (  # noqa: E402
    RUNTIME_VERSION,
    AuditLog,
    AuthorityModel,
    DecisionEngine,
    ProfileRegistry,
    SigningKey,
    Verdict,
    canonical_bytes,
    hash_payload,
    sha256_hex,
)

from mcc_core.deployment_mode import (  # noqa: E402
    is_enforcement_mode,
    refuse_development_settings,
    service_key_problems,
)

from mcc_core.agent_signature import resolve_caller  # noqa: E402

from .pilot_policy import PILOT_POLICY, pilot_policy_hash  # noqa: E402


# ---------- Settings ----------

class GatewaySettings(BaseSettings):
    signing_key_path: str = ""
    signing_key_id: str = "mcc-gateway-dev-key-1"
    token_issuer: str = "mcc/core"
    token_audience: str = "egress-gate-1"
    token_ttl_seconds: int = 60

    # Audit Checkpoint signing key -- a SEPARATE Ed25519 identity from
    # signing_key_path/signing_key_id above (Decision Tokens). Required
    # property: Decision Token signing authority != Audit Checkpoint
    # signing authority. See src/mcc_checkpoint/checkpoint_signing.py.
    # Checkpoint GENERATION itself runs out-of-process (see
    # scripts/run_checkpoint_generator.py, MCC_CHECKPOINT_* env vars) --
    # this key is used here only for /ready's verify_anchors check.
    checkpoint_signing_key_path: str = ""
    checkpoint_signing_key_id: str = "mcc-checkpoint-anchor-key-1"

    audit_log_path: str = "audit.jsonl"
    policy_id: str = "pilot-authority/v1"

    # "inline" enforces verdicts; "observe" records but does not enforce.
    mode: str = "observe"

    api_key: str = "demo-key"
    # Operator boundary for approve/deny/invalidate/revoke/trust admin. Empty
    # disables all operator actions (fail closed).
    operator_api_key: str = ""
    # PR #105: the trusted tenant/security-domain identity for this gateway
    # instance's single agent credential (``api_key`` above) -- resolved
    # here, server-side, at process startup, never from a request body
    # field. This gateway design has always supported exactly one agent
    # credential per instance; "pilot" preserves the identity the existing
    # single-tenant deployment already implicitly used everywhere else
    # (``gateway.app.get_caller`` below, ``main.py``'s default tenant).
    # Real multi-tenant HTTP auth (several tenants sharing one gateway
    # instance) is out of this phase's scope -- see the PR #105 report.
    tenant_id: str = "pilot"

    model_config = SettingsConfigDict(env_prefix="MCC_GATEWAY_")


settings = GatewaySettings()


def enforcement_problems(cfg: GatewaySettings) -> List[str]:
    """Development-grade settings an enforcement gateway must not run with."""
    problems = service_key_problems(
        api_key_name="MCC_GATEWAY_API_KEY", api_key=cfg.api_key,
        operator_key_name="MCC_GATEWAY_OPERATOR_API_KEY", operator_key=cfg.operator_api_key)
    if not cfg.signing_key_path.strip():
        problems.append("MCC_GATEWAY_SIGNING_KEY_PATH is not set (ephemeral signing key)")
    if cfg.mode.strip().lower() != "inline":
        problems.append("MCC_GATEWAY_MODE is not 'inline' (verdicts would not be enforced)")
    return problems


# Evaluated once at startup, before any key is generated or route is mounted.
# An unrecognized MCC_DEPLOYMENT_MODE raises here too.
ENFORCEMENT = is_enforcement_mode()
if ENFORCEMENT:
    refuse_development_settings(enforcement_problems(settings))


# ---------- Models ----------

class Decision(str, Enum):
    ALLOW = "ALLOW"
    DENY = "DENY"
    ESCALATE = "ESCALATE"
    CONSTRAIN = "CONSTRAIN"


class EvaluateRequest(BaseModel):
    # Strict at the top level: an unrecognized field is a rejection (422), not
    # a silent no-op (PR #80). ``context`` stays a generic, unvalidated dict by
    # design — action payload shapes are domain-specific (see docstrings on
    # PaymentProfile/InfraProfile/RoboticsProfile) and are not a single fixed
    # schema this endpoint could enforce without redesigning the profile layer.
    model_config = ConfigDict(extra="forbid")

    identity: str = Field(..., min_length=1, description="Who is asking to act")
    action: str = Field(..., min_length=1, description="What they want to do")
    context: Dict[str, Any] = Field(
        default_factory=dict, description="Parameters of the action"
    )
    # Generic, domain-neutral operation binding (optional). When provided they
    # are signed into the decision token and bound at the gate.
    transaction_id: Optional[str] = None
    idempotency_key: Optional[str] = None
    actor_id: Optional[str] = None
    resource_id: Optional[str] = None
    # Per-request override of the gateway mode; falls back to the deployment default.
    mode: Optional[str] = None


class EvaluateResponse(BaseModel):
    decision: Decision
    reason: str
    audit_id: str
    # Detached Ed25519 signature of the decision token (ALLOW/CONSTRAIN only).
    signature: Optional[str] = None
    # Full signed decision token; the artifact the execution gate verifies.
    decision_token: Optional[Dict[str, Any]] = None
    constraints: Dict[str, Any] = Field(default_factory=dict)
    # The body the verdict authorizes: original context for ALLOW, rewritten
    # (clamped) context for CONSTRAIN. The decision token is signed over this.
    forward_context: Dict[str, Any] = Field(default_factory=dict)
    # Human-readable list of rewrites applied for CONSTRAIN (empty otherwise).
    applied_constraints: List[str] = Field(default_factory=list)
    # False in observe mode: decision recorded, interceptor must not block on it.
    enforce: bool = True
    mode: str = "observe"
    authority_required: Optional[str] = None
    policy_ref: str = ""
    trace_id: str = ""
    # Echo of the generic operation binding the token was issued against, so the
    # interceptor can re-present it to the gate/coordinator unchanged.
    transaction_id: Optional[str] = None
    idempotency_key: Optional[str] = None
    actor_id: Optional[str] = None
    resource_id: Optional[str] = None


# ---------- Auth ----------

def get_caller(request: Request, x_api_key: Optional[str] = Header(default=None)) -> str:
    # The tenant's shared key, or (V05 part 2) a registered, active per-agent
    # credential of this tenant -- so an agent needs only its own key. These
    # routes are decision-only/read-only and grant no agent identity.
    if x_api_key is not None and secrets.compare_digest(
            x_api_key.encode(), settings.api_key.encode()):
        return "pilot"
    registry = getattr(globals().get("governance"), "agent_credentials", None)
    if registry is not None and resolve_caller(
            registry, request.scope, x_api_key, tenant_id=settings.tenant_id).agent is not None:
        return "pilot"
    raise HTTPException(status_code=401, detail="INVALID_API_KEY")


# ---------- Gateway ----------

class Gateway:
    def __init__(self) -> None:
        # The authority policy in force, and a hash that binds every decision
        # token to the exact configuration that produced it.
        self.authority = AuthorityModel.from_config(PILOT_POLICY)
        self.policy_hash = pilot_policy_hash()
        # Action-specific profiles. Payment actions surface their authorization
        # fields as signed auth_claims; everything else uses the generic profile.
        self.profiles = ProfileRegistry.default_pilot()

        if settings.signing_key_path:
            self.signing_key = SigningKey.from_pem_file(
                settings.signing_key_path, settings.signing_key_id
            )
            self.ephemeral_key = False
        else:
            self.signing_key = SigningKey.generate(settings.signing_key_id)
            self.ephemeral_key = True

        # Audit Checkpoint signing key: deliberately a SEPARATE key from
        # self.signing_key above. load_checkpoint_signing_key raises if
        # checkpoint_signing_key_path is misconfigured to the same file as
        # signing_key_path, so this authority split cannot be silently
        # collapsed back into one key by configuration error.
        from mcc_checkpoint import load_checkpoint_signing_key

        self.checkpoint_signing_key = load_checkpoint_signing_key(
            key_path=settings.checkpoint_signing_key_path,
            key_id=settings.checkpoint_signing_key_id,
            forbidden_key_path=settings.signing_key_path or None,
        )
        self.checkpoint_ephemeral_key = not settings.checkpoint_signing_key_path
        # Latched fail-closed state: once a checkpoint-anchor mismatch is
        # observed, readiness never silently recovers on its own within
        # this process's lifetime (see _checkpoint_anchors_ok / /ready) --
        # "never silently continue" per the anchor-mismatch semantics this
        # is required to preserve.
        self.checkpoint_anchor_mismatch_latched = False

        self.audit = AuditLog(settings.audit_log_path)
        self.engine = DecisionEngine(
            signing_key=self.signing_key,
            issuer=settings.token_issuer,
            audience=settings.token_audience,
            policy_id=settings.policy_id,
            policy_hash=self.policy_hash,
            token_ttl_seconds=settings.token_ttl_seconds,
        )

    @staticmethod
    def _trace(identity: str) -> str:
        return hashlib.sha256((identity + uuid.uuid4().hex).encode()).hexdigest()[:12]

    def evaluate(self, req: EvaluateRequest) -> EvaluateResponse:
        trace_id = self._trace(req.identity)
        # An enforcement deployment has no shadow mode: a request field must
        # not be able to turn enforcement off.
        mode = "inline" if ENFORCEMENT else (req.mode or settings.mode).lower()
        enforce = mode == "inline"

        # 1. The verdict follows from authority, not from a bare condition.
        authority = self.authority.evaluate(
            identity=req.identity, action=req.action, context=req.context
        )
        decision = Decision(authority.verdict.value)
        reason = authority.reason
        constraints = authority.constraints
        # The body the verdict authorizes (rewritten for CONSTRAIN). The token
        # is signed over this, so the gate binds to what is actually forwarded.
        forward_context = dict(authority.forward_context)
        applied = list(authority.applied_changes)

        # 2. Record before releasing any authority: no audit entry, no token.
        try:
            entry = self.audit.append(
                {
                    "kind": "evaluate",
                    "identity": req.identity,
                    "action": req.action,
                    "context_hash": hash_payload(req.context),
                    "forward_context_hash": hash_payload(forward_context)
                    if forward_context
                    else None,
                    "applied_constraints": applied,
                    "decision": decision.value,
                    "reason": reason,
                    "authority_required": authority.authority_required,
                    "mandate_holder": authority.mandate_holder,
                    "mode": mode,
                    "enforced": enforce,
                    "policy_id": settings.policy_id,
                    "policy_hash": self.policy_hash,
                    "trace_id": trace_id,
                }
            )
            audit_id = entry["hash"]
        except Exception:
            return EvaluateResponse(
                decision=Decision.DENY,
                reason="audit log unavailable; fail-closed",
                audit_id="",
                enforce=enforce,
                mode=mode,
                policy_ref=f"{settings.policy_id}@{self.policy_hash}",
                trace_id=trace_id,
            )

        # 3. Sign ALLOW/CONSTRAIN into a decision token; downgrade to DENY on
        #    any signing failure (fail-closed).
        decision_token: Optional[Dict[str, Any]] = None
        signature: Optional[str] = None
        if authority.verdict in (Verdict.ALLOW, Verdict.CONSTRAIN):
            try:
                profile = self.profiles.for_action(req.action)
                decision_token = self.engine.issue_token(
                    verdict=authority.verdict.value,
                    subject=req.identity,
                    action=req.action,
                    payload=forward_context,
                    constraints=constraints,
                    audit_ref=audit_id,
                    transaction_id=req.transaction_id,
                    idempotency_key=req.idempotency_key,
                    # PR #105: the trusted tenant identity for THIS gateway
                    # instance (never a request-body field) -- so any
                    # downstream coordinator (an interceptor / the egress
                    # proxy) that later actuates against this token has the
                    # mandatory tenant-scoped durable identity it requires.
                    tenant_id=settings.tenant_id,
                    actor_id=req.actor_id or req.identity,
                    resource_id=req.resource_id,
                    # Profile-derived, action-specific authorization claims (e.g.
                    # beneficiary/amount/currency for payments); empty for generic
                    # actions. Covered by the Ed25519 signature like every claim.
                    auth_claims=profile.auth_claims(forward_context),
                )
                signature = decision_token["sig"]
            except Exception:
                decision = Decision.DENY
                reason = "decision token unavailable; fail-closed"
                decision_token = None
                signature = None
                constraints = {}
                forward_context = {}
                applied = []
                try:
                    self.audit.append(
                        {
                            "kind": "downgrade",
                            "identity": req.identity,
                            "action": req.action,
                            "decision": Decision.DENY.value,
                            "reason": "token issuance failed; downgraded to DENY",
                            "trace_id": trace_id,
                        }
                    )
                except Exception:
                    pass

        return EvaluateResponse(
            decision=decision,
            reason=reason,
            audit_id=audit_id,
            signature=signature,
            decision_token=decision_token,
            constraints=constraints,
            forward_context=forward_context,
            applied_constraints=applied,
            enforce=enforce,
            mode=mode,
            authority_required=authority.authority_required,
            policy_ref=f"{settings.policy_id}@{self.policy_hash}",
            trace_id=trace_id,
            transaction_id=req.transaction_id,
            idempotency_key=req.idempotency_key,
            actor_id=req.actor_id or req.identity,
            resource_id=req.resource_id,
        )

    def verify_chain(self) -> Dict[str, Any]:
        valid = AuditLog.verify_chain(settings.audit_log_path)
        entries = self._read_entries()
        head = entries[-1]["hash"] if entries else None
        return {
            "valid": valid,
            "entries": len(entries),
            "head_hash": head,
            "signing_kid": self.signing_key.kid,
            "public_key_b64": self.signing_key.public_key_b64(),
        }

    def _read_entries(self) -> List[Dict[str, Any]]:
        import json

        path = Path(settings.audit_log_path)
        if not path.exists():
            return []
        out: List[Dict[str, Any]] = []
        for line in path.read_text(encoding="utf-8").splitlines():
            if line.strip():
                out.append(json.loads(line))
        return out


gateway = Gateway()


# ---------- FastAPI ----------

app = FastAPI(
    title="MCC-Core Gateway",
    version=RUNTIME_VERSION,
    description=(
        "Gate-as-a-service: authority-driven verdicts, Ed25519 decision "
        "tokens, append-only signed audit. The interceptor calls /evaluate "
        "on the execution path."
    ),
)


@app.on_event("startup")
async def _start_audit_integrity_monitor() -> None:
    """P2-A3: arm the periodic background verification loop now that an
    event loop actually exists (``build_governance_service()`` runs before
    one does, so it can only run the synchronous startup pass -- see its
    own docstring comment). A no-op when the feature is not configured."""
    if governance.integrity_monitor is not None:
        governance.integrity_monitor.start_periodic_verification()


@app.on_event("shutdown")
async def _stop_audit_integrity_monitor() -> None:
    if governance.integrity_monitor is not None:
        await governance.integrity_monitor.stop_periodic_verification()


def get_evaluate_caller(request: Request, x_api_key: Optional[str] = Header(default=None)):
    """F1: ``(tenant_id, agent)`` for /evaluate -- the AuthenticatedAgent of a
    registered per-agent credential, or ``None`` for the shared tenant key."""
    from .governance_api import evaluate_caller_dep
    registry = getattr(globals().get("governance"), "agent_credentials", None)
    return evaluate_caller_dep(settings.api_key, settings.tenant_id, registry)(request, x_api_key)


@app.post("/evaluate", response_model=EvaluateResponse, response_model_exclude_none=False)
def evaluate(req: EvaluateRequest, caller=Depends(get_evaluate_caller)) -> EvaluateResponse:
    # F1: /evaluate signs a decision token for ``identity``/``actor_id`` and
    # its verdict follows that identity's mandates. An agent credential may
    # evaluate only as itself; in strict mode the shared tenant key may not
    # evaluate as a registered agent. Refused before any audit record/token.
    from .governance_api import enforce_evaluate_identity
    gov = globals().get("governance")
    enforce_evaluate_identity(
        caller, identity=req.identity, actor_id=req.actor_id,
        mode=getattr(gov, "agent_identity_mode", "strict"),
        agent_credentials=getattr(gov, "agent_credentials", None))
    return gateway.evaluate(req)


@app.get("/verify")
def verify(_caller: str = Depends(get_caller)) -> Dict[str, Any]:
    """Recompute the audit hash chain and report integrity."""
    return gateway.verify_chain()


@app.get("/export")
def export(
    _caller: str = Depends(get_caller),
    fmt: str = Query("jsonl", pattern="^(jsonl|json)$"),
) -> Response:
    """Hand the append-only signed audit log to an external auditor.

    The export is self-verifying: it carries the chain-validity flag and the
    Ed25519 public key needed to check every issued decision token.
    """
    import json

    entries = gateway._read_entries()
    valid = AuditLog.verify_chain(settings.audit_log_path)
    if fmt == "jsonl":
        body = "\n".join(json.dumps(e, sort_keys=True) for e in entries)
        return PlainTextResponse(
            body,
            media_type="application/x-ndjson",
            headers={"Content-Disposition": "attachment; filename=mcc-audit.jsonl"},
        )
    payload = {
        "chain_valid": valid,
        "entries": entries,
        "signing": {
            "algorithm": "Ed25519",
            "kid": gateway.signing_key.kid,
            "public_key_b64": gateway.signing_key.public_key_b64(),
        },
        "policy_ref": f"{settings.policy_id}@{gateway.policy_hash}",
    }
    return Response(
        json.dumps(payload, sort_keys=True),
        media_type="application/json",
        headers={"Content-Disposition": "attachment; filename=mcc-audit.json"},
    )


@app.get("/health")
def health() -> Dict[str, Any]:
    return {
        "status": "ok",
        "mode": settings.mode,
        "fail_closed": True,
        "token_audience": settings.token_audience,
        "policy_hash": gateway.policy_hash,
        "signing": {
            "algorithm": "Ed25519",
            "kid": gateway.signing_key.kid,
            "public_key_b64": gateway.signing_key.public_key_b64(),
            "ephemeral_key": gateway.ephemeral_key,
        },
        "policy_ref": f"{settings.policy_id}@{gateway.policy_hash}",
    }


# ---------- Governance HTTP layer (mandates, approvals, trust) ----------
#
# Built from env-selected backends and the trust set. In MCC_ENV=pilot an
# invalid/empty trust configuration raises here and refuses startup (no silent
# fallback to a development key); dev/test default to an empty trust set.

from .governance_api import (  # noqa: E402
    build_governance_service,
    mount_approval_routes,
    mount_consensus_routes,
    mount_mandate_routes,
)

governance = build_governance_service(
    engine=gateway.engine, signing_key=gateway.signing_key, audit=gateway.audit,
    policy_hash=gateway.policy_hash, token_audience=settings.token_audience,
)
mount_mandate_routes(app, governance, api_key=settings.api_key,
                     operator_key=settings.operator_api_key, tenant_id=settings.tenant_id)
mount_approval_routes(app, governance, api_key=settings.api_key,
                      operator_key=settings.operator_api_key, tenant_id=settings.tenant_id)
mount_consensus_routes(app, governance, api_key=settings.api_key,
                       operator_key=settings.operator_api_key, tenant_id=settings.tenant_id)


# ---------- Universal Proposal Service (Phase 1) — additive, non-actuating ----------
#
# Transport-neutral proposal/status boundary (docs/MCC_UNIVERSAL_PROPOSAL_SERVICE_PHASE1.md).
# Reads the coordinator's OWN durable-execution registry instance for status
# composition (never a second, independently-constructed one) so status
# reflects the exact same state the real execution path would see — but never
# mutates it: only ``get_state`` is ever called (see
# ``tests/test_proposal_service_architecture_guards.py``).

from mcc_proposal import MCCProposalService, proposal_registry_from_env  # noqa: E402

from .proposal_api import mount_proposal_routes, tenants_from_env  # noqa: E402

proposal_service = MCCProposalService(
    proposals=proposal_registry_from_env(),
    profiles=gateway.profiles,
    durable_execution_state=governance.coordinator.idempotency,
)
# F1b: proposals are bound to the individually authenticated principal (the
# SAME hash-only registry as the governance routes); MCC_PROPOSAL_TENANTS
# shared tenant keys are honoured only in explicit legacy-shared-key mode.
mount_proposal_routes(app, proposal_service, tenants=tenants_from_env(),
                      agent_credentials=governance.agent_credentials,
                      identity_mode=governance.agent_identity_mode)


# ---------- Readiness ----------
#
# Liveness is /health (the process is up). Readiness additionally proves the
# dependencies a deployment *requires* are reachable/configured, so an
# orchestrator only routes traffic once the runtime can actually fail closed
# with shared state. The check itself is fail-closed: any unreachable required
# dependency, or any error, yields ready=false (HTTP 503).

_REDIS_BACKEND_VARS = (
    "MCC_NONCE_BACKEND", "MCC_IDEMPOTENCY_BACKEND", "MCC_VELOCITY_BACKEND",
    "MCC_APPROVAL_BACKEND", "MCC_CHALLENGE_BACKEND", "MCC_REVOCATION_BACKEND",
)


def _redis_required(env) -> bool:
    return any(env.get(v, "").strip().lower() == "redis" for v in _REDIS_BACKEND_VARS)


async def _redis_ok(env) -> bool:
    from mcc_core.redis_client import RedisConfigError, redis_client_from_env

    try:
        client = redis_client_from_env(env)
    except RedisConfigError:
        return False
    try:
        return bool(await client.ping())
    except Exception:  # noqa: BLE001 — unreachable Redis is not-ready, fail-closed
        return False
    finally:
        try:
            await client.aclose()
        except Exception:  # noqa: BLE001
            pass


def _checkpoint_anchors_ok(env) -> bool:
    """Additive, opt-in readiness check (Scenario G mitigation: external
    checkpoint anchoring). Never touches Decision Token / gate
    ALLOW-DENY-ESCALATE-CONSTRAIN semantics — this only recomputes live
    audit-chain segments against externally anchored checkpoints and
    reports pass/fail, exactly like the existing Redis/consensus/challenge
    checks above. Verifies against ``gateway.checkpoint_signing_key`` — the
    dedicated Audit Checkpoint key, NEVER ``gateway.signing_key`` (Decision
    Tokens) — preserving signing-key separation all the way through to
    verification, not just issuance.

    Fail-closed AND latched: any exception (misconfiguration, unreachable
    anchor store, or a real ``AuditAnchorMismatchError``) is not-ready,
    never a warning. Once a genuine ``AuditAnchorMismatchError`` is
    observed, ``gateway.checkpoint_anchor_mismatch_latched`` is set and
    this always returns ``False`` from then on for this process's
    lifetime — a later check that would otherwise look clean (e.g. an
    anchor store that recovers, or a transient read) never silently
    un-latches readiness. No verified audit integrity, no execution
    readiness: this never re-arms itself.
    """
    if gateway.checkpoint_anchor_mismatch_latched:
        return False
    try:
        from mcc_checkpoint import AuditAnchorMismatchError, anchor_store_from_env, verify_anchors

        store = anchor_store_from_env(env)
        try:
            result = verify_anchors(
                audit_path=settings.audit_log_path,
                anchor_store=store,
                trusted_public_key=gateway.checkpoint_signing_key.public_key(),
            )
        except AuditAnchorMismatchError:
            gateway.checkpoint_anchor_mismatch_latched = True
            raise
        return bool(result.ok)
    except Exception:  # noqa: BLE001 — any failure is not-ready, fail-closed
        return False


@app.get("/ready")
async def ready(response: Response) -> Dict[str, Any]:
    import os

    env = os.environ
    checks: Dict[str, Any] = {
        "signing_key": True,
        "ephemeral_signing_key": gateway.ephemeral_key,
        "trust_issuers": len(governance.trust_set.summary()),
    }

    consensus_required = env.get("MCC_REQUIRE_CONSENSUS", "").strip().lower() in (
        "1", "true", "yes", "on")
    if consensus_required:
        checks["consensus_verifier"] = governance.consensus_verifier is not None
    challenge_required = env.get("MCC_REQUIRE_CHALLENGE", "").strip().lower() in (
        "1", "true", "yes", "on")
    if challenge_required:
        checks["challenge_service"] = governance.challenge_service is not None

    checkpoint_anchor_verification_required = env.get(
        "MCC_REQUIRE_CHECKPOINT_ANCHOR_VERIFICATION", "").strip().lower() in (
        "1", "true", "yes", "on")
    if checkpoint_anchor_verification_required:
        checks["checkpoint_anchors"] = _checkpoint_anchors_ok(env)

    # P2-A3: additive, operational-visibility only -- this does NOT replace
    # the two mandatory enforcement boundaries (GovernanceService's
    # issuance gate, EnforcementCoordinator's dispatch gate), which run on
    # every governed call regardless of whether anything ever reads
    # /ready. ``audit_integrity_state`` is reported whenever the monitor
    # is configured at all; it is only in the REQUIRED set (and so able to
    # flip readiness) when MCC_REQUIRE_AUDIT_INTEGRITY is set.
    from .governance_api import audit_integrity_required
    if governance.integrity_monitor is not None:
        state = await governance.integrity_monitor.current_state()
        checks["audit_integrity_state"] = str(getattr(state, "value", state))
        if audit_integrity_required(env):
            checks["audit_integrity"] = checks["audit_integrity_state"] == "HEALTHY"

    redis_required = _redis_required(env)
    checks["redis_required"] = redis_required
    if redis_required:
        checks["redis"] = await _redis_ok(env)

    required_flags = [v for k, v in checks.items()
                      if k in ("signing_key", "consensus_verifier", "challenge_service",
                               "checkpoint_anchors", "redis", "audit_integrity")]
    ready_now = all(required_flags)
    if not ready_now:
        response.status_code = 503
    return {"ready": ready_now, "checks": checks}


if __name__ == "__main__":
    import uvicorn

    uvicorn.run(app, host="0.0.0.0", port=8001)
