"""Governance HTTP API — thin transport over GovernanceService.

Route handlers do exactly three things: validate the request schema, call the
service, and shape the response. No governance decision logic lives here, and
there is no endpoint that reaches the upstream without going through the
coordinator + gate. Two authentication boundaries:

* **agent** (``X-API-Key``)      — propose/verify/execute.
* **operator** (a request signed by a registered operator, or ``X-Operator-Key``) — approve/deny/invalidate/revoke/trust admin.

Mandate routes are mounted here; approval routes are added by
``mount_approval_routes`` (separate module surface).
"""

from __future__ import annotations

import os
import secrets
from typing import Any, Dict, List, Optional

from fastapi import Depends, FastAPI, Header, HTTPException, Request
from pydantic import BaseModel, ConfigDict, Field

from .agent_identity import (
    AGENT_IDENTITY_LEGACY,
    AGENT_IDENTITY_STRICT,
    AgentCredentialConfigError,
    AgentCredentialRegistry,
    AgentIdentityError,
    agent_identity_mode_from_env,
    evaluate_identity_error,
)
from .governance_service import GovernanceService

from mcc_core.agent_signature import install_agent_auth, resolve_caller
from mcc_core.operator_signature import install_operator_auth, signed_operator
from mcc_core.mandate import InMemoryRevocationRegistry


# ---------- schemas (strict: unknown fields rejected) ----------

class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid")


class MandateVerifyRequest(_Strict):
    mandate: Dict[str, Any]
    subject: str = Field(min_length=1)
    action: str = Field(min_length=1)
    resource: Optional[str] = None
    policy_hash: Optional[str] = None


class MandateVerifyResponse(_Strict):
    verified: bool
    reason: str
    mandate_id: Optional[str] = None
    issuer_id: Optional[str] = None
    constraints: Optional[Dict[str, Any]] = None


class MandateExecuteRequest(_Strict):
    mandate: Dict[str, Any]
    actor: str = Field(min_length=1)
    action: str = Field(min_length=1)
    resource: Optional[str] = None
    context: Dict[str, Any] = Field(default_factory=dict)
    transaction_id: Optional[str] = None
    idempotency_key: Optional[str] = None
    # PR-2: optional raw EvidenceAttestation (mcc_attestation schema
    # mcc-attestation/1). Optional at the transport level for backward
    # compatibility; whether it is REQUIRED is a trusted Control-policy
    # decision (AttestationRequirement), never a caller choice -- an action
    # with no configured requirement ignores this field exactly as before,
    # and an action that DOES require attestation still fails closed (no
    # token) when this is omitted. Never a pre-computed "verified" flag: the
    # server always re-verifies the raw document itself.
    attestation: Optional[Dict[str, Any]] = None


class ExecuteResponse(_Strict):
    status: str
    reason: str
    decision: Optional[str] = None
    audit_ref: Optional[str] = None
    execution: Any = None


class RevocationStatusResponse(_Strict):
    mandate_id: str
    status: str


class OkResponse(_Strict):
    ok: bool
    detail: Optional[str] = None


class CredentialRevokeResponse(_Strict):
    ok: bool
    # False with the in-memory backend: only this process knows, until it restarts.
    shared: bool
    audited: bool


class ApprovalCreateRequest(_Strict):
    actor: str = Field(min_length=1)
    action: str = Field(min_length=1)
    resource: Optional[str] = None
    transaction_id: Optional[str] = None
    policy_hash: Optional[str] = None
    payload_hash: Optional[str] = None
    constraints: Optional[Dict[str, Any]] = None
    ttl_seconds: Optional[int] = Field(default=None, ge=1)
    # The exact proposed operation payload, stored verbatim on the record so
    # an independently configured AuthorityPolicy (never supplied by this
    # caller) can evaluate it at approve()-time. Creating this record is
    # still only ever a REQUEST -- it never by itself grants anything.
    payload: Dict[str, Any] = Field(default_factory=dict)


class ApprovalCreateResponse(_Strict):
    request_id: str
    state: str


class ApprovalStatusResponse(_Strict):
    request_id: str
    state: str
    actor: str
    action: str
    resource: Optional[str] = None
    transaction_id: Optional[str] = None
    created_at: int
    expires_at: int


class ApprovalReviewResponse(_Strict):
    """Operator-only: everything the approval would authorize."""
    schema_: str = Field(alias="schema")
    request_id: str
    state: str
    tenant_id: Optional[str] = None
    actor: str
    action: str
    action_hash: str
    resource: Optional[str] = None
    transaction_id: Optional[str] = None
    policy_hash: Optional[str] = None
    payload: Dict[str, Any]
    payload_hash: Optional[str] = None
    constraints: Dict[str, Any]
    created_at: int
    expires_at: int
    review_digest: str


class ApprovalApproveRequest(_Strict):
    # The review_digest returned by GET /approvals/{id}/review. Always checked
    # when present; mandatory when the server requires review.
    review_digest: Optional[str] = None


class ApprovalDecisionResponse(_Strict):
    request_id: str
    state: str
    mandate: Optional[Dict[str, Any]] = None


class ApprovalExecuteRequest(_Strict):
    mandate: Dict[str, Any]
    actor: str = Field(min_length=1)
    action: str = Field(min_length=1)
    resource: Optional[str] = None
    context: Dict[str, Any] = Field(default_factory=dict)
    transaction_id: Optional[str] = None
    idempotency_key: Optional[str] = None
    # PR-2: see MandateExecuteRequest.attestation.
    attestation: Optional[Dict[str, Any]] = None


class ConsensusVerifyRequest(_Strict):
    votes: List[Dict[str, Any]]
    actor: str = Field(min_length=1)
    action: str = Field(min_length=1)
    resource: Optional[str] = None
    context: Dict[str, Any] = Field(default_factory=dict)
    nonce: Optional[str] = None


class ConsensusVerifyResponse(_Strict):
    verdict: str
    reason: str
    agreement: int
    threshold: int
    evaluators: List[str]
    rejected_votes: int


class ConsensusExecuteRequest(_Strict):
    votes: List[Dict[str, Any]]
    actor: str = Field(min_length=1)
    action: str = Field(min_length=1)
    resource: Optional[str] = None
    context: Dict[str, Any] = Field(default_factory=dict)
    transaction_id: Optional[str] = None
    idempotency_key: Optional[str] = None
    nonce: Optional[str] = None
    challenge_id: Optional[str] = None
    # PR-2: see MandateExecuteRequest.attestation.
    attestation: Optional[Dict[str, Any]] = None


class ChallengeCreateRequest(_Strict):
    actor: str = Field(min_length=1)
    action: str = Field(min_length=1)
    resource: Optional[str] = None
    context: Dict[str, Any] = Field(default_factory=dict)
    ttl_seconds: Optional[int] = Field(default=None, ge=1)


class ChallengeCreateResponse(_Strict):
    challenge_id: str
    nonce: str
    action: str
    actor: str
    resource: Optional[str] = None
    payload_hash: str
    policy_hash: Optional[str] = None
    # F1: the server-resolved tenant and authenticated principal the challenge
    # is bound to; evaluators sign votes for exactly this tenant.
    tenant_id: Optional[str] = None
    principal_id: Optional[str] = None
    issued_at: int
    expires_at: int


# ---------- auth boundaries ----------

def _is_shared_key(presented: Optional[str], api_key: str) -> bool:
    return presented is not None and secrets.compare_digest(presented.encode(), str(api_key).encode())


def _auth_deps(app: FastAPI, api_key: str, operator_key: Optional[str], tenant_id: str,
               agent_credentials=None):
    operators = install_operator_auth(app, operator_key=operator_key, agents=agent_credentials)

    def require_agent(request: Request, x_api_key: Optional[str] = Header(default=None)) -> str:
        # Non-identity agent routes: the mount's shared tenant key, or any
        # registered, active per-agent credential OF THIS TENANT (V05).
        if agent_credentials is not None and resolve_caller(
                agent_credentials, request.scope, x_api_key, tenant_id=tenant_id).agent is not None:
            return tenant_id
        if not _is_shared_key(x_api_key, api_key):
            raise HTTPException(status_code=401, detail="INVALID_API_KEY")
        # PR #105: the trusted tenant/security-domain identity for THIS
        # gateway instance's agent credential -- resolved server-side at
        # mount time (see ``tenant_id`` on ``build_governance_service`` /
        # ``MCC_GATEWAY_TENANT_ID``), never accepted from the request body.
        # A caller cannot widen, override, or spoof it via any payload
        # field: it is not read from ``req`` anywhere in this module.
        return tenant_id

    def require_operator(request: Request,
                         x_operator_key: Optional[str] = Header(default=None)) -> Optional[str]:
        """The operator who signed the request; None for the shared key, which
        does not say who used it."""
        if operators is not None:
            operator = signed_operator(request.scope, tenant_id=tenant_id)
            if operator is None:
                raise HTTPException(status_code=403, detail="OPERATOR_SIGNATURE_REQUIRED")
            return operator
        # No operator key configured, or a missing/incorrect one -> no operator
        # actions (fail closed with 403, not a 422 validation error).
        if not operator_key or x_operator_key is None or not secrets.compare_digest(
                x_operator_key.encode(), operator_key.encode()):
            raise HTTPException(status_code=403, detail="INVALID_OPERATOR_KEY")
        return None

    return require_agent, require_operator


def _identity_dep(api_key: str, tenant_id: str, agent_credentials, mode: str):
    """V05 (part 2): authentication for IDENTITY routes (mandate execution,
    approval creation, approval execution). Returns ``(tenant_id, agent)``,
    where ``agent`` is the trusted AuthenticatedAgent resolved from a
    registered credential, by its key or its verified request signature --
    never from the body, a mandate, or any other header. Fail closed:

    * registered + active + this tenant  -> the agent
    * registered but revoked             -> 403 AGENT_CREDENTIAL_REVOKED
    * registered for another tenant      -> 403 AGENT_CREDENTIAL_WRONG_TENANT
    * the mount's shared tenant key      -> 403 AGENT_IDENTITY_REQUIRED
      (strict); ``(tenant, None)`` only in explicit legacy-shared-key mode
    * anything else                      -> 401 INVALID_API_KEY
    """
    def require_identity(request: Request, x_api_key: Optional[str] = Header(default=None)):
        if agent_credentials is not None:
            res = resolve_caller(agent_credentials, request.scope, x_api_key, tenant_id=tenant_id)
            if res.agent is not None:
                return tenant_id, res.agent
            if res.error in ("AGENT_CREDENTIAL_REVOKED", "AGENT_CREDENTIAL_WRONG_TENANT"):
                raise HTTPException(status_code=403, detail=res.error)
        if _is_shared_key(x_api_key, api_key):
            if mode == AGENT_IDENTITY_LEGACY:
                return tenant_id, None
            raise HTTPException(status_code=403, detail=(
                "AGENT_IDENTITY_REQUIRED: the shared tenant credential cannot assert an "
                "agent identity; use a registered per-agent credential"))
        raise HTTPException(status_code=401, detail="INVALID_API_KEY")

    return require_identity


def evaluate_caller_dep(api_key: str, tenant_id: str, agent_credentials):
    """F1: authentication for decision routes (``POST /evaluate``). Returns
    ``(tenant_id, agent)``: the trusted AuthenticatedAgent for a registered,
    active credential of this tenant, or ``(tenant_id, None)`` for the
    mount's shared tenant (service) key. A revoked / other-tenant credential
    is 403; anything else 401. Pair with :func:`enforce_evaluate_identity`."""
    def evaluate_caller(request: Request, x_api_key: Optional[str] = Header(default=None)):
        if agent_credentials is not None:
            res = resolve_caller(agent_credentials, request.scope, x_api_key, tenant_id=tenant_id)
            if res.agent is not None:
                return tenant_id, res.agent
            if res.error in ("AGENT_CREDENTIAL_REVOKED", "AGENT_CREDENTIAL_WRONG_TENANT"):
                raise HTTPException(status_code=403, detail=res.error)
        if _is_shared_key(x_api_key, api_key):
            return tenant_id, None
        raise HTTPException(status_code=401, detail="INVALID_API_KEY")

    return evaluate_caller


def enforce_evaluate_identity(caller, *, identity, actor_id, mode, agent_credentials) -> None:
    """F1: refuse (403) a decision request naming an identity the caller may
    not evaluate as -- BEFORE any authority evaluation, audit record or token
    (see :func:`gateway.agent_identity.evaluate_identity_error`)."""
    tenant, agent = caller
    err = evaluate_identity_error(agent, tenant_id=tenant, identities=(identity, actor_id),
                                  mode=mode, registry=agent_credentials)
    if err is not None:
        raise HTTPException(status_code=403, detail=err)


def _mount_identity(app, service, api_key, tenant_id, agent_credentials):
    registry = agent_credentials if agent_credentials is not None else getattr(
        service, "agent_credentials", None)
    mode = getattr(service, "agent_identity_mode", AGENT_IDENTITY_STRICT)
    if registry is not None and registry.resolve(api_key, tenant_id=tenant_id).error \
            != "AGENT_CREDENTIAL_UNKNOWN":
        # V05: one secret must not mean both "any agent of this tenant" and
        # "this particular agent". Ambiguous configuration fails closed.
        raise AgentCredentialConfigError(
            "the mount's shared tenant key is also registered as a per-agent credential; "
            "give each agent its own key")
    install_agent_auth(app, registry)
    _bind_credential_revocations(service, app)
    return registry, _identity_dep(api_key, tenant_id, registry, mode)


def _bind_credential_revocations(service, app) -> None:
    """F2: the coordinator re-checks a token's agent credential against the
    SAME revocation list the auth middleware asks (one object, so an
    in-memory revocation is seen by both)."""
    revocations = getattr(app.state, "mcc_agent_revocations", None)
    coordinator = getattr(service, "coordinator", None)
    if revocations is not None and coordinator is not None \
            and getattr(coordinator, "credential_revocations", None) is None:
        coordinator.credential_revocations = revocations


def mount_mandate_routes(app: FastAPI, service: GovernanceService, *, api_key: str,
                         operator_key: Optional[str], tenant_id: str = "pilot",
                         agent_credentials=None) -> None:
    registry, require_identity = _mount_identity(app, service, api_key, tenant_id, agent_credentials)
    require_agent, require_operator = _auth_deps(app, api_key, operator_key, tenant_id, registry)

    @app.post("/mandates/verify", response_model=MandateVerifyResponse)
    async def verify_mandate(req: MandateVerifyRequest, _=Depends(require_agent)):
        out = await service.verify_mandate(
            mandate=req.mandate, subject=req.subject, action=req.action,
            resource=req.resource, policy_hash=req.policy_hash,
        )
        return MandateVerifyResponse(verified=out.verified, reason=out.reason,
                                     mandate_id=out.mandate_id, issuer_id=out.issuer_id,
                                     constraints=out.constraints)

    @app.post("/mandates/execute", response_model=ExecuteResponse)
    async def execute_with_mandate(req: MandateExecuteRequest, ident=Depends(require_identity)):
        tenant, agent = ident
        out = await service.execute_with_mandate(
            mandate=req.mandate, actor=req.actor, action=req.action, resource=req.resource,
            context=req.context, transaction_id=req.transaction_id,
            idempotency_key=req.idempotency_key, tenant_id=tenant, attestation=req.attestation,
            agent=agent,
        )
        return ExecuteResponse(status=out.status, reason=out.reason, decision=out.decision,
                               audit_ref=out.audit_ref, execution=out.execution)

    @app.get("/mandates/{mandate_id}/revocation", response_model=RevocationStatusResponse)
    async def revocation_status(mandate_id: str, _=Depends(require_agent)):
        return RevocationStatusResponse(mandate_id=mandate_id,
                                        status=await service.revocation_status(mandate_id))

    @app.post("/mandates/{mandate_id}/revoke", response_model=OkResponse)
    async def revoke_mandate(mandate_id: str, _=Depends(require_operator)):
        return OkResponse(ok=await service.revoke_mandate(mandate_id))

    # ---- trust administration (operator) ----

    @app.get("/trust")
    async def trust_summary(_=Depends(require_operator)) -> List[dict]:
        return service.trust_set.summary()

    @app.post("/trust/issuers/{issuer_id}/disable", response_model=OkResponse)
    async def disable_issuer(issuer_id: str, _=Depends(require_operator)):
        return OkResponse(ok=service.trust_set.disable_issuer(issuer_id))

    @app.post("/trust/keys/{kid}/revoke", response_model=OkResponse)
    async def revoke_key(kid: str, _=Depends(require_operator)):
        return OkResponse(ok=service.trust_set.revoke_key(kid))


    @app.post("/agents/credentials/{credential_id}/revoke", response_model=CredentialRevokeResponse)
    async def revoke_agent_credential(credential_id: str, operator=Depends(require_operator)):
        """Refuse this agent or operator credential from the next request on, on every
        service sharing the revocation list. There is no undo: provision a new
        credential. Mark it revoked in the registry file as well."""
        known = [r for r in (registry, app.state.mcc_operators) if r is not None]
        if not any(r.has_credential(credential_id) for r in known):
            raise HTTPException(status_code=404, detail="UNKNOWN_AGENT_CREDENTIAL")
        revocations = app.state.mcc_agent_revocations
        if not await revocations.revoke(credential_id):
            raise HTTPException(status_code=503, detail="NOT_REVOKED: the revocation list is unavailable")
        try:                                        # never a reason to keep a credential alive
            service.coordinator.audit.append(
                {"kind": "agent_credential_revoked", "credential_id": credential_id,
                 **({"operator": operator} if operator else {})})
            audited = True
        except Exception:  # noqa: BLE001
            audited = False
        return CredentialRevokeResponse(
            ok=True, audited=audited, shared=not isinstance(revocations, InMemoryRevocationRegistry))


def mount_approval_routes(app: FastAPI, service: GovernanceService, *, api_key: str,
                          operator_key: Optional[str], tenant_id: str = "pilot",
                          agent_credentials=None) -> None:
    """ESCALATE approval endpoints. Operators approve/deny/invalidate; agents
    create requests and execute the approved single-use mandate. Human approval
    never executes — it only mints bounded authority."""
    registry, require_identity = _mount_identity(app, service, api_key, tenant_id, agent_credentials)
    require_agent, require_operator = _auth_deps(app, api_key, operator_key, tenant_id, registry)

    @app.post("/approvals", response_model=ApprovalCreateResponse)
    async def create_approval(req: ApprovalCreateRequest, ident=Depends(require_identity)):
        tenant, agent = ident
        from mcc_core.authority import constraint_errors
        bad = constraint_errors(req.constraints)
        if bad:
            # R3: a controlled rejection, never an HTTP 500 or a silent skip.
            raise HTTPException(status_code=422, detail="INVALID_CONSTRAINTS: " + "; ".join(bad))
        from mcc_core.action_name import action_name_error
        bad_action = action_name_error(req.action)
        if bad_action:
            # R4: a controlled rejection before any record exists.
            raise HTTPException(status_code=422, detail="INVALID_ACTION_NAME: " + bad_action)
        from mcc_core.approvals import (
            ApprovalLimitUnavailable,
            ApprovalRequestLimitError,
            ApprovalTTLError,
        )
        try:
            out = await service.create_approval(
                actor=req.actor, action=req.action, resource=req.resource,
                transaction_id=req.transaction_id, policy_hash=req.policy_hash,
                payload_hash=req.payload_hash, constraints=req.constraints,
                ttl_seconds=req.ttl_seconds,
                # The trusted, server-resolved tenant identity (never a request
                # field -- see require_agent) and the exact requested payload,
                # stored verbatim so a configured independent AuthorityPolicy can
                # evaluate the real operation at approve()-time rather than
                # trusting anything supplied there.
                tenant_id=tenant, payload=req.payload,
                # V05: the trusted, individually authenticated agent. It may only
                # request approval for itself.
                agent=agent,
            )
        except AgentIdentityError as exc:
            raise HTTPException(status_code=403, detail=str(exc))
        except ApprovalTTLError as exc:
            raise HTTPException(status_code=422, detail=f"INVALID_TTL: {exc}")
        except ApprovalRequestLimitError as exc:
            raise HTTPException(status_code=429, detail=str(exc),
                                headers={"Retry-After": str(exc.retry_after)})
        except ApprovalLimitUnavailable:
            raise HTTPException(status_code=503, detail="APPROVAL_LIMIT_UNAVAILABLE")
        return ApprovalCreateResponse(**out)

    @app.get("/approvals/{request_id}", response_model=ApprovalStatusResponse)
    async def get_approval(request_id: str, _=Depends(require_agent)):
        rec = await service.get_approval(request_id)
        if rec is None:
            raise HTTPException(status_code=404, detail="approval not found")
        return ApprovalStatusResponse(**rec)

    @app.get("/approvals/{request_id}/review", response_model=ApprovalReviewResponse)
    async def review_approval(request_id: str, _=Depends(require_operator)):
        # Operator boundary: the view carries the raw payload, which the
        # agent-facing status above deliberately omits.
        view = await service.review_approval(request_id)
        if view is None:
            raise HTTPException(status_code=404, detail="approval not found")
        return ApprovalReviewResponse(**view)

    @app.post("/approvals/{request_id}/approve", response_model=ApprovalDecisionResponse)
    async def approve(request_id: str, req: Optional[ApprovalApproveRequest] = None,
                      operator=Depends(require_operator)):
        from mcc_core.approvals import ApprovalReviewError
        try:
            mandate = await service.approve(
                request_id, review_digest=req.review_digest if req else None, operator=operator)
        except ApprovalReviewError as exc:
            raise HTTPException(status_code=409, detail=str(exc))
        if mandate is None:
            rec = await service.get_approval(request_id)
            state = rec["state"] if rec else "NOT_FOUND"
            raise HTTPException(status_code=409, detail=f"not approvable in state {state}")
        return ApprovalDecisionResponse(request_id=request_id, state="APPROVED", mandate=mandate)

    @app.post("/approvals/{request_id}/deny", response_model=ApprovalDecisionResponse)
    async def deny(request_id: str, operator=Depends(require_operator)):
        if not await service.deny(request_id, operator=operator):
            raise HTTPException(status_code=409, detail="not deniable in current state")
        return ApprovalDecisionResponse(request_id=request_id, state="DENIED")

    @app.post("/approvals/{request_id}/invalidate", response_model=ApprovalDecisionResponse)
    async def invalidate(request_id: str, operator=Depends(require_operator)):
        if not await service.invalidate(request_id, operator=operator):
            raise HTTPException(status_code=409, detail="not invalidatable in current state")
        return ApprovalDecisionResponse(request_id=request_id, state="INVALIDATED")

    @app.post("/approvals/{request_id}/execute", response_model=ExecuteResponse)
    async def execute_with_approval(request_id: str, req: ApprovalExecuteRequest,
                                    ident=Depends(require_identity)):
        tenant, agent = ident
        # R1 defense-in-depth: the path names the approval being exercised;
        # the presented mandate must be the one minted for exactly it. (The
        # authoritative binding is enforced in GovernanceService /
        # EnforcementCoordinator; this only rejects an inconsistent request
        # before any authority is evaluated.)
        presented = req.mandate.get("approval_id") if isinstance(req.mandate, dict) else None
        if presented != request_id:
            return ExecuteResponse(
                status="BLOCKED", decision="DENY",
                reason="APPROVAL_ID_MISMATCH: mandate was not minted for this approval request",
            )
        out = await service.execute_with_approval(
            mandate=req.mandate, actor=req.actor, action=req.action, resource=req.resource,
            context=req.context, transaction_id=req.transaction_id,
            idempotency_key=req.idempotency_key, tenant_id=tenant, attestation=req.attestation,
            agent=agent,
        )
        return ExecuteResponse(status=out.status, reason=out.reason, decision=out.decision,
                               audit_ref=out.audit_ref, execution=out.execution)


def mount_consensus_routes(app: FastAPI, service: GovernanceService, *, api_key: str,
                           operator_key: Optional[str], tenant_id: str = "pilot",
                           agent_credentials=None) -> None:
    """Multi-Context Consensus endpoints: N-of-M independent signed evaluators
    must agree before a token is issued. /verify is a pure check; /execute runs
    the one coordinator path only on consensus.

    F1: all three are IDENTITY routes (like /mandates/execute). Each requires
    a registered per-agent credential of this tenant whose principal equals
    the requested ``actor``; the mount's shared tenant key grants no agent
    identity here (403 AGENT_IDENTITY_REQUIRED in strict mode). Before F1 any
    tenant key could name any ``actor`` and execute under consensus as that
    agent (verified on PR #135 head 2761f4f)."""
    _registry, require_identity = _mount_identity(app, service, api_key, tenant_id, agent_credentials)

    @app.post("/consensus/challenge", response_model=ChallengeCreateResponse)
    async def create_challenge(req: ChallengeCreateRequest, ident=Depends(require_identity)):
        tenant, agent = ident
        out = await service.issue_challenge(
            action=req.action, actor=req.actor, resource=req.resource,
            context=req.context, ttl_seconds=req.ttl_seconds, tenant_id=tenant, agent=agent)
        if "error" in out:
            raise HTTPException(status_code=403 if out.get("identity_error") else 409,
                                detail=out["error"])
        return ChallengeCreateResponse(**out)

    @app.post("/consensus/verify", response_model=ConsensusVerifyResponse)
    async def verify_consensus(req: ConsensusVerifyRequest, ident=Depends(require_identity)):
        tenant, agent = ident
        out = await service.verify_consensus(votes=req.votes, action=req.action,
                                             context=req.context, actor=req.actor,
                                             resource=req.resource, nonce=req.nonce,
                                             tenant_id=tenant, agent=agent)
        if out.pop("identity_error", False):
            raise HTTPException(status_code=403, detail=out["reason"])
        return ConsensusVerifyResponse(**out)

    @app.post("/consensus/execute", response_model=ExecuteResponse)
    async def execute_with_consensus(req: ConsensusExecuteRequest, ident=Depends(require_identity)):
        tenant, agent = ident
        out = await service.execute_with_consensus(
            votes=req.votes, actor=req.actor, action=req.action, resource=req.resource,
            context=req.context, transaction_id=req.transaction_id,
            idempotency_key=req.idempotency_key, tenant_id=tenant, nonce=req.nonce,
            challenge_id=req.challenge_id, attestation=req.attestation, agent=agent)
        return ExecuteResponse(status=out.status, reason=out.reason, decision=out.decision,
                               audit_ref=out.audit_ref, execution=out.execution)


# ---------- service builder ----------

def _httpx_upstream(base: str, timeout: float = 10.0):
    import httpx

    from mcc_core.action_name import action_endpoint_url

    async def upstream(action: str, payload: Dict[str, Any]) -> Dict[str, Any]:
        # R4: the action is one validated path segment; ActionNameError is
        # raised BEFORE any connection (GovernanceService rejects such an
        # action earlier still -- this is the sink's own defense).
        url = action_endpoint_url(base, action)
        async with httpx.AsyncClient(timeout=timeout) as client:
            resp = await client.post(url, json=payload)
            try:
                body = resp.json()
            except Exception:
                body = resp.text
            return {"upstream_status": resp.status_code, "body": body}

    return upstream


def build_governance_service(
    *, engine, signing_key, audit, policy_hash: str, token_audience: str,
    env: Optional[Dict[str, str]] = None, upstream=None,
) -> GovernanceService:
    """Assemble a GovernanceService from env-selected backends, reusing the
    gateway's decision engine, signing key, and audit chain. Refuses startup in
    pilot if the trust configuration is invalid (TrustConfigError)."""
    from mcc_core import (
        ApprovalService,
        ChallengeService,
        EnforcementCoordinator,
        ExecutionGate,
        ProfileRegistry,
        SigningKey,
        VelocityLimit,
        approval_max_ttl_from_env,
        approval_request_limit_from_env,
        approval_registry_from_env,
        approval_require_review_from_env,
        challenge_registry_from_env,
        idempotency_registry_from_env,
        nonce_registry_from_env,
        revocation_registry_from_env,
        velocity_registry_from_env,
    )
    from mcc_core.deployment_mode import EnforcementConfigError, is_enforcement_mode
    from mcc_core.trusted_time import trusted_time_source_from_env

    from .pilot_policy import PILOT_VELOCITY
    from .trust import trust_set_from_env

    env = os.environ if env is None else env
    trust_set = trust_set_from_env(env)
    # Clock-skew hardening (PR #122 round 3): ONE shared, validated clock
    # for this gateway instance -- see mcc_core.trusted_time. Defaults to
    # this process's own clock (MCC_TIME_TRUST_BACKEND unset/"local"); opts
    # into a shared, skew/availability/rollback-validated Redis clock via
    # MCC_TIME_TRUST_BACKEND=redis. Fails closed at startup (raises) on
    # misconfiguration -- never silently falls back to an unverified clock.
    time_source = trusted_time_source_from_env(env)

    approver_path = env.get("MCC_APPROVER_SIGNING_KEY_PATH", "").strip()
    approver_kid = env.get("MCC_APPROVER_KEY_ID", "mcc-approver-1")
    if approver_path:
        approver_key = SigningKey.from_pem_file(approver_path, approver_kid)
    elif is_enforcement_mode(env):
        raise EnforcementConfigError(
            ["MCC_APPROVER_SIGNING_KEY_PATH is not set (ephemeral approval signer)"])
    else:
        approver_key = SigningKey.generate(approver_kid)
    # The gateway is itself the approval issuer: trust its approver public key
    # by construction (not via external config).
    trust_set.add_runtime_issuer("mcc/approvals", approver_key.kid, approver_key.public_key())

    # Shared nonce registry: reused for both decision-token replay protection
    # (the gate) and PR-2 attestation replay protection (PreExecutionControl,
    # below). Sharing the instance is safe -- and exactly what the task asks
    # for ("reuse the existing mcc_core.nonce replay primitive") -- because
    # the two nonce spaces are domain-separated at the *key* level: token
    # nonces are bare, attestation nonces are always prefixed
    # ``attestation:<attester_id>:<nonce>`` by PreExecutionControl, so the two
    # domains can never collide even sharing one Redis-backed registry.
    shared_nonce_registry = nonce_registry_from_env(env)
    gate = ExecutionGate(
        trusted_keys={signing_key.kid: signing_key.public_key()},
        audience=token_audience, nonce_registry=shared_nonce_registry,
        policy_hash=policy_hash, time_source=time_source,
    )
    revocation = revocation_registry_from_env(env)
    # Independent authority-side policy for unattended ESCALATE auto-approval
    # (PROPOSAL != PERMISSION): None unless MCC_AUTHORITY_POLICY_CONFIG is
    # set, in which case approve() below requires its own ALLOW -- an
    # authenticated operator key alone is no longer sufficient. Fails closed
    # at startup (raises) if the env var is set but the file is missing or
    # malformed -- never silently falls back to "no restriction".
    from mcc_core import authority_policy_from_env

    authority_policy = authority_policy_from_env(env)
    velocity_registry = velocity_registry_from_env(env)
    approvals = ApprovalService(approval_registry_from_env(env), approver_key,
                                authority_policy=authority_policy, time_source=time_source,
                                max_ttl_seconds=approval_max_ttl_from_env(env),
                                require_review=approval_require_review_from_env(
                                    env, has_authority_policy=authority_policy is not None),
                                audit=audit,
                                request_limit=approval_request_limit_from_env(env),
                                request_limit_registry=velocity_registry)

    limits = {pat: [VelocityLimit.from_config(i) for i in items]
              for pat, items in PILOT_VELOCITY.items()}

    def limits_for(action: str):
        import fnmatch
        for pat, lst in limits.items():
            if fnmatch.fnmatchcase(action, pat):
                return lst
        return []

    # Optional Multi-Context Consensus: a separate trust set of evaluator keys
    # plus an N-of-M threshold. Disabled (None) unless a config is provided.
    consensus_verifier = _build_consensus_verifier(env)

    # Verifiable Delegation (owner-to-agent): a dedicated owner trust root,
    # loaded from its OWN config file via its OWN env var -- deliberately
    # never the gateway's mandate/approval ``trust_set`` or the consensus
    # evaluator trust config built above. This is what makes self-issuance
    # architecturally impossible for an agent to forge, not merely
    # discouraged by convention. Disabled (None) unless configured; every
    # call to ``execute_with_delegation`` then fails closed ("not
    # configured") rather than falling back to any other trust source.
    delegation_verifier = _build_delegation_verifier(env, revocation, time_source)

    # Mandatory consensus: when MCC_REQUIRE_CONSENSUS is set, the coordinator
    # refuses to actuate any governed action without a valid N-of-M consensus
    # bound to the token. Refuse fail-open startup: require a verifier to exist.
    require_consensus = _env_flag(env, "MCC_REQUIRE_CONSENSUS")
    if require_consensus and consensus_verifier is None:
        raise RuntimeError(
            "MCC_REQUIRE_CONSENSUS is set but no consensus trust config "
            "(MCC_CONSENSUS_TRUST_CONFIG) was provided; refusing fail-open startup"
        )

    # Consensus challenge: the gateway issues the one-time nonce. The challenge
    # store is single-use and TTL-bounded; the coordinator consumes it before
    # actuation. Always available; MCC_REQUIRE_CHALLENGE makes a gateway-issued
    # challenge mandatory for actuation (clients can no longer supply a nonce).
    challenge_service = ChallengeService(challenge_registry_from_env(env), time_source=time_source)
    require_challenge = _env_flag(env, "MCC_REQUIRE_CHALLENGE")

    # PR-2: optional Pre-Execution Attestation Control. Disabled (None) unless
    # MCC_ATTESTATION_REQUIREMENTS_CONFIG is set -- every action's behavior is
    # then identical to before PR-2. Reuses shared_nonce_registry (see above).
    pre_execution_control = _build_pre_execution_control(env, shared_nonce_registry, time_source)

    # P2-A3: optional automatic audit-chain integrity verification +
    # mandatory fail-closed enforcement. The ENTIRE subsystem -- building
    # the monitor, running the startup verification pass, and wiring it
    # into the coordinator/service -- is skipped unless
    # MCC_REQUIRE_AUDIT_INTEGRITY is set, so every existing
    # deployment/test that does not opt in gets integrity_monitor=None on
    # both the coordinator and the service -> byte-for-byte unchanged
    # pre-P2-A3 behavior (in particular: a freshly started, empty audit
    # file must NEVER cause an unrelated caller's first governed action to
    # be blocked -- that only happens once this is explicitly turned on,
    # at which point the explicit trusted-bootstrap policy, not a default,
    # decides it). Mirrors MCC_REQUIRE_CONSENSUS's fail-closed-at-startup
    # convention when it IS turned on: refuses startup if the monitor
    # cannot be built, or if the mandatory startup verification pass
    # itself does not report HEALTHY. When enabled, that synchronous pass
    # runs BEFORE this function returns a usable service -- no executable
    # authority is ever issued before it completes -- and the periodic
    # background pass is armed to start as soon as an event loop exists
    # (this function itself runs before one does; see gateway/app.py's
    # startup hook, which calls
    # ``integrity_monitor.start_periodic_verification()``).
    #
    # In enforcement mode it is always on (audit_integrity_required).
    require_audit_integrity = audit_integrity_required(env)
    integrity_monitor = None
    if require_audit_integrity:
        integrity_monitor = _build_audit_integrity_monitor(env, audit, time_source)
        if integrity_monitor is None:
            raise RuntimeError(
                "MCC_REQUIRE_AUDIT_INTEGRITY is set but the audit-integrity monitor "
                "could not be built (check MCC_AUDIT_INTEGRITY_BACKEND / MCC_REDIS_URL); "
                "refusing fail-open startup"
            )
        import asyncio

        async def _run_startup_check_and_release_connections():
            # Hardening-round Finding 2: this whole block runs before any
            # ASGI event loop exists (build_governance_service() itself is
            # synchronous), so this is the FIRST use of a Redis-backed
            # registry's async client, and it happens inside a throwaway
            # loop that asyncio.run() tears down the instant this
            # coroutine returns. redis.asyncio connections are bound to
            # whichever loop is running when first used; reusing them from
            # a LATER, different loop (gateway/app.py's own startup hook
            # running start_periodic_verification(), and every live
            # request's current_state() call -- all on the real uvicorn
            # loop) raises/hangs. Disconnecting here, still inside THIS
            # SAME throwaway loop before it is torn down, makes the
            # registry lazily establish brand-new connections, bound to
            # whichever loop next uses it, the next time it is touched.
            # See tests/test_audit_integrity_redis_event_loop.py (real
            # Redis, not a mock) and
            # AuditIntegrityMonitor.reset_connections_for_new_event_loop's
            # own docstring.
            state = await integrity_monitor.run_startup_verification()
            await integrity_monitor.reset_connections_for_new_event_loop()
            return state

        startup_state = asyncio.run(_run_startup_check_and_release_connections())
        if str(getattr(startup_state, "value", startup_state)) != "HEALTHY":
            raise RuntimeError(
                "audit integrity is required (MCC_REQUIRE_AUDIT_INTEGRITY, or "
                "MCC_DEPLOYMENT_MODE=enforcement) but the startup audit-chain "
                f"integrity verification did not report HEALTHY (got {startup_state!s}); "
                "refusing fail-open startup. For the FIRST start with a new, empty audit "
                "log set MCC_AUDIT_INTEGRITY_ALLOW_EMPTY_BOOTSTRAP=1 once and then remove it"
            )

    coordinator = EnforcementCoordinator(
        gate=gate, idempotency=idempotency_registry_from_env(env),
        velocity=velocity_registry, audit=audit,
        profiles=ProfileRegistry.default_pilot(), velocity_limits_for=limits_for,
        revocation_registry=revocation, approvals=approvals,
        consensus_verifier=consensus_verifier, require_consensus=require_consensus,
        challenges=challenge_service, require_challenge=require_challenge,
        time_source=time_source,
        max_dispatch_staleness_seconds=_max_dispatch_staleness_from_env(env),
        integrity_monitor=integrity_monitor,
        # F1: votes + challenges re-checked against the token's signed tenant.
        bind_consensus_tenant=True,
    )

    if upstream is None:
        base = env.get("MCC_UPSTREAM_BASE", "").strip()
        if base and _env_flag(env, "MCC_UPSTREAM_RECEIPT_VERIFY"):
            # Opt-in receipt-verifying governed-executor adapter: EXECUTED only
            # after the external service confirms a receipt matching the executed
            # payload + correlation id (default behaviour is unchanged).
            from pilot_notify import receipt_verifying_upstream
            upstream = receipt_verifying_upstream(base)
        else:
            upstream = _httpx_upstream(base) if base else None

    service = GovernanceService(
        engine=engine, coordinator=coordinator, trust_set=trust_set,
        revocation_registry=revocation, approvals=approvals,
        profiles=ProfileRegistry.default_pilot(), upstream=upstream, policy_hash=policy_hash,
        consensus_verifier=consensus_verifier, challenge_service=challenge_service,
        pre_execution_control=pre_execution_control, time_source=time_source,
        delegation_verifier=delegation_verifier,
        integrity_monitor=integrity_monitor,
        mandate_tenant_mode=_mandate_tenant_mode_from_env(env),
        agent_identity_mode=agent_identity_mode_from_env(env),
    )
    # V05 (part 2): the per-agent credential registry (server-side only).
    # A malformed or ambiguous file refuses startup. Unset -> no registered
    # agents: in strict mode every identity route then fails closed (403),
    # while non-identity routes keep working with the shared tenant key.
    creds_path = env.get("MCC_AGENT_CREDENTIALS_CONFIG", "").strip()
    service.agent_credentials = (AgentCredentialRegistry.from_file(creds_path)
                                 if creds_path else AgentCredentialRegistry())
    return service


def _mandate_tenant_mode_from_env(env) -> str:
    """V05: MCC_MANDATE_TENANT_MODE, a server-side setting only.

    * unset / ``strict`` (default): every signed mandate must carry a tenant_id
      equal to this gateway's tenant (tenant isolation).
    * ``legacy-unscoped``: explicit compatibility for mandates issued without a
      tenant_id. Such mandates are accepted in ANY tenant, so this mode does
      NOT provide tenant isolation for them. A mandate that carries the claim
      is still enforced.

    Any other value refuses startup (fail-closed); it is never silently
    defaulted."""
    from mcc_core.deployment_mode import refuse_legacy_isolation
    from mcc_core.mandate import (
        MANDATE_TENANT_LEGACY,
        MANDATE_TENANT_MODES,
        MANDATE_TENANT_STRICT,
    )

    raw = env.get("MCC_MANDATE_TENANT_MODE", "").strip()
    mode = raw or MANDATE_TENANT_STRICT
    if mode not in MANDATE_TENANT_MODES:
        raise ValueError(
            f"MCC_MANDATE_TENANT_MODE={raw!r} is invalid; expected one of {MANDATE_TENANT_MODES}")
    if mode == MANDATE_TENANT_LEGACY:
        refuse_legacy_isolation("MCC_MANDATE_TENANT_MODE", mode, env)
    return mode


def audit_integrity_required(env) -> bool:
    """Whether the audit-integrity control is mandatory: when asked for, and
    always in an enforcement deployment, where switching it off is refused."""
    from mcc_core.deployment_mode import is_enforcement_mode, refuse_development_settings

    if not is_enforcement_mode(env):
        return _env_flag(env, "MCC_REQUIRE_AUDIT_INTEGRITY")
    if env.get("MCC_REQUIRE_AUDIT_INTEGRITY", "").strip() and not _env_flag(
            env, "MCC_REQUIRE_AUDIT_INTEGRITY"):
        refuse_development_settings(
            ["MCC_REQUIRE_AUDIT_INTEGRITY is off (the audit chain would not be verified)"])
    return True


def _env_flag(env, name: str) -> bool:
    return env.get(name, "").strip().lower() in ("1", "true", "yes", "on")


# Clock-skew hardening (PR #122 round 5): the default bound on real-time
# staleness between EnforcementCoordinator.enforce()'s authorization checks
# and its durable dispatch commit -- generous enough to never trip under
# normal backend latency, tight enough to catch a stuck/attacked backend
# letting a token/mandate/approval reach dispatch long after it was checked.
DEFAULT_MAX_DISPATCH_STALENESS_SECONDS = 30.0


def _max_dispatch_staleness_from_env(env) -> Optional[float]:
    raw = env.get("MCC_MAX_DISPATCH_STALENESS_SECONDS", "").strip()
    if not raw:
        return DEFAULT_MAX_DISPATCH_STALENESS_SECONDS
    if raw.lower() in ("0", "off", "disabled", "none"):
        return None
    try:
        value = float(raw)
    except ValueError as exc:
        raise RuntimeError(
            f"MCC_MAX_DISPATCH_STALENESS_SECONDS={raw!r} is not a valid number"
        ) from exc
    # PR #122 round 6, Finding 2: a bare ``value <= 0`` check does NOT catch
    # NaN or infinity -- ``float("nan")`` and ``float("inf")``/``"Infinity"``
    # all parse successfully without raising, and ``nan <= 0`` / ``inf <= 0``
    # are both False, so both would have been ACCEPTED here. Downstream,
    # ``staleness > nan`` and ``staleness > inf`` are ALWAYS False in Python
    # -- either value would silently disable the dispatch-staleness
    # protection entirely while still looking "configured" (as opposed to
    # the explicit, honest ``off``/``0``/``disabled``/``none`` above).
    # Delegates to the same helper RedisTimeSource already uses for its own
    # threshold validation (mcc_core.trusted_time) -- one validated-
    # positive-finite-seconds contract for every clock-trust threshold.
    from mcc_core.trusted_time import TimeTrustConfigError, _validate_positive_finite

    try:
        return _validate_positive_finite(value, "MCC_MAX_DISPATCH_STALENESS_SECONDS")
    except TimeTrustConfigError as exc:
        raise RuntimeError(str(exc)) from exc


def _build_pre_execution_control(env, nonce_registry, time_source=None):
    """Build the optional PR-2 Pre-Execution Attestation Control boundary.

    Disabled (returns ``None``) unless ``MCC_ATTESTATION_REQUIREMENTS_CONFIG``
    is set -- every action's behavior is then exactly what it was before
    PR-2. When requirements ARE configured, a trust config
    (``MCC_ATTESTATION_TRUST_CONFIG``) is REQUIRED: refuses fail-open startup
    (mirrors ``MCC_REQUIRE_CONSENSUS``'s existing convention) rather than
    silently running with attestation requirements no attester could ever
    satisfy.
    """
    import base64
    import json
    from pathlib import Path

    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    from mcc_attestation import AttesterTrustAnchor, AttesterTrustStore

    from .pre_execution_control import AttestationRequirementRegistry, PreExecutionControl

    requirements_path = env.get("MCC_ATTESTATION_REQUIREMENTS_CONFIG", "").strip()
    if not requirements_path:
        return None

    requirements_cfg = json.loads(Path(requirements_path).read_text(encoding="utf-8"))
    registry = AttestationRequirementRegistry.from_config(requirements_cfg)

    trust_path = env.get("MCC_ATTESTATION_TRUST_CONFIG", "").strip()
    if not trust_path:
        raise RuntimeError(
            "MCC_ATTESTATION_REQUIREMENTS_CONFIG is set but MCC_ATTESTATION_TRUST_CONFIG is not; "
            "refusing fail-open startup with attestation requirements no attester could ever satisfy"
        )
    trust_cfg = json.loads(Path(trust_path).read_text(encoding="utf-8"))
    anchors = []
    for item in trust_cfg:
        public_key = Ed25519PublicKey.from_public_bytes(base64.b64decode(item["public_key_b64"]))
        anchors.append(AttesterTrustAnchor(
            attester_id=item["attester_id"], kid=item["kid"], public_key=public_key,
            allowed_evidence_types=frozenset(item["evidence_types"]),
        ))
    trust_store = AttesterTrustStore(anchors)

    return PreExecutionControl(requirements=registry, trust_store=trust_store,
                               nonce_registry=nonce_registry, time_source=time_source)


def _build_audit_integrity_monitor(env, audit, time_source=None):
    """Build the optional P2-A3 ``AuditIntegrityMonitor``. Always attempted
    (mirrors ``_build_consensus_verifier``'s "always attempt, let the
    caller decide whether absence refuses startup" convention) -- selecting
    ``MCC_AUDIT_INTEGRITY_BACKEND=redis`` without a usable ``MCC_REDIS_URL``
    propagates as ``None`` here (never a silent downgrade to in-memory);
    ``build_governance_service`` below is what turns that into a fail-closed
    startup refusal when ``MCC_REQUIRE_AUDIT_INTEGRITY`` is set.
    """
    from mcc_core.audit_integrity import (
        DEFAULT_FRESHNESS_GRACE_SECONDS,
        DEFAULT_PERIODIC_INTERVAL_SECONDS,
        AuditIntegrityMonitor,
        IntegrityConfigError,
        integrity_state_registry_from_env,
    )

    try:
        registry = integrity_state_registry_from_env(env)
    except IntegrityConfigError:
        return None

    def _f(key: str, default: float) -> float:
        raw = env.get(key, "").strip()
        if not raw:
            return default
        try:
            return float(raw)
        except ValueError as exc:
            raise RuntimeError(f"{key}={raw!r} is not a valid number") from exc

    allow_empty_bootstrap = _env_flag(env, "MCC_AUDIT_INTEGRITY_ALLOW_EMPTY_BOOTSTRAP")
    freshness_grace_seconds = _f(
        "MCC_AUDIT_INTEGRITY_FRESHNESS_GRACE_SECONDS", DEFAULT_FRESHNESS_GRACE_SECONDS
    )
    periodic_interval_seconds = _f(
        "MCC_AUDIT_INTEGRITY_INTERVAL_SECONDS", DEFAULT_PERIODIC_INTERVAL_SECONDS
    )
    return AuditIntegrityMonitor(
        audit, registry,
        allow_empty_bootstrap=allow_empty_bootstrap,
        freshness_grace_seconds=freshness_grace_seconds,
        periodic_interval_seconds=periodic_interval_seconds,
        time_source=time_source,
    )


def _build_consensus_verifier(env):
    import json
    from pathlib import Path

    from mcc_core import ConsensusPolicy, ConsensusVerifier
    from .trust import load_trust_config

    path = env.get("MCC_CONSENSUS_TRUST_CONFIG", "").strip()
    if not path:
        return None
    trust = load_trust_config(json.loads(Path(path).read_text(encoding="utf-8")))
    import time
    threshold = int(env.get("MCC_CONSENSUS_THRESHOLD", "3"))
    return ConsensusVerifier(
        trusted_keys=trust.active_trusted_keys(now=int(time.time())),
        policy=ConsensusPolicy(threshold=threshold),
    )


def _build_delegation_verifier(env, revocation, time_source):
    """Load the owner trust root for Verifiable Delegation from its own,
    dedicated config file (``MCC_DELEGATION_OWNER_TRUST_CONFIG``) -- reusing
    the same strict ``TrustSet``/``load_trust_config`` loader the consensus
    evaluator trust config above uses, but as an entirely separate TrustSet
    instance. Never falls back to the gateway's mandate/approval trust_set or
    to the consensus trust config: those are different trust domains (a
    business-partner mandate issuer or an evaluator is not an owner).
    Disabled (returns None) unless configured -- ``execute_with_delegation``
    then fails closed rather than silently accepting any key.
    """
    import json
    from pathlib import Path

    from mcc_core import DelegationVerifier
    from .trust import load_trust_config

    path = env.get("MCC_DELEGATION_OWNER_TRUST_CONFIG", "").strip()
    if not path:
        return None
    trust = load_trust_config(json.loads(Path(path).read_text(encoding="utf-8")))
    import time

    return DelegationVerifier(
        trusted_owner_keys=trust.active_trusted_keys(now=int(time.time())),
        revocation_registry=revocation,
        time_source=time_source,
    )
