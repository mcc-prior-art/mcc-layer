"""GovernanceService — wiring (not logic) for the governance HTTP layer.

This object holds the already-built governance primitives and exposes thin
orchestration methods the HTTP routers call. It contains **no** governance
decision logic: every decision is made by the existing components —
``MandateVerifier`` / ``MandateAuthority`` (authority), ``ExecutionGate``
(token + binding + nonce), ``EnforcementCoordinator`` (the a-h order, idempotency,
velocity, revocation re-check, approval consume, audit-before-actuation), and
the registries. The service only resolves trust, builds the per-request verifier
from trusted public keys, and routes governed execution through the one
coordinator path:

    authority verification -> decision token -> gate -> audit-before-actuation
    -> upstream execution

There is no second execution path: the only way these methods reach the
upstream is via ``coordinator.enforce(executor=...)``.
"""

from __future__ import annotations

import functools
import logging
import re
import time
from dataclasses import dataclass, field, replace
from typing import Any, Awaitable, Callable, Dict, Optional

from mcc_core import (
    ActuationStatus,
    ApprovalService,
    DecisionEngine,
    DelegationAuthority,
    DelegationVerifier,
    EnforcementCoordinator,
    MandateAuthority,
    MandateVerifier,
    ProfileError,
    ProfileRegistry,
    RevocationStatus,
    Verdict,
    delegation_velocity_descriptor,
    delegation_velocity_limit,
    hash_action,
    hash_payload,
)
from mcc_core.action_name import action_name_error, validate_action_name
from mcc_core.challenge import challenge_identity_error
from mcc_core.deployment_mode import refuse_legacy_isolation
from mcc_core.mandate import (
    MANDATE_TENANT_LEGACY,
    MANDATE_TENANT_MODES,
    MANDATE_TENANT_STRICT,
    mandate_budget,
    mandate_tenant_error,
)
from mcc_core.trusted_time import LocalTimeSource, TimeTrustError, TrustedTimeSource

from .agent_identity import (
    AGENT_IDENTITY_LEGACY,
    AGENT_IDENTITY_MODES,
    AGENT_IDENTITY_STRICT,
    AgentIdentityError,
    AuthenticatedAgent,
    agent_identity_error,
)
from .pre_execution_control import PreExecutionControl


def _missing_logical_operation_id(idempotency_key: Optional[str]) -> bool:
    """Round 25 remediation — transport-layer defense-in-depth ONLY: the real,
    unavoidable enforcement point is ``EnforcementCoordinator.enforce()``
    itself (it fails closed on a missing/empty/whitespace idempotency_key
    regardless of what happens here). This early check exists purely so an
    execution request without a usable logical-operation identity is
    rejected before any authority is spent minting a signed token, never as
    a substitute for the coordinator's own check."""
    return not isinstance(idempotency_key, str) or not idempotency_key.strip()


def _missing_tenant_id(tenant_id: Optional[str]) -> bool:
    """PR #105 remediation — transport-layer defense-in-depth ONLY, mirroring
    ``_missing_logical_operation_id`` exactly: the real, unavoidable
    enforcement point is ``EnforcementCoordinator.enforce()`` itself (it
    fails closed on a missing/empty/whitespace ``tenant_id`` claim on the
    token regardless of what happens here). This early check exists purely
    so an execution request without a trusted tenant/security-domain
    identity is rejected before any authority is spent minting a signed
    token, never as a substitute for the coordinator's own check."""
    return not isinstance(tenant_id, str) or not tenant_id.strip()


from .trust import TrustSet

_log = logging.getLogger("mcc.gateway")

# An upstream executor performs the real side effect for governed execution.
# It is the *only* thing the coordinator's executor calls.
Upstream = Callable[[str, Dict[str, Any]], Awaitable[Any]]


@dataclass(frozen=True)
class VerifyOutcome:
    verified: bool
    reason: str
    mandate_id: Optional[str] = None
    issuer_id: Optional[str] = None
    constraints: Optional[Dict[str, Any]] = None


@dataclass(frozen=True)
class ExecOutcome:
    status: str            # EXECUTED / BLOCKED / EXECUTION_FAILED
    reason: str
    decision: Optional[str] = None
    audit_ref: Optional[str] = None
    execution: Any = None
    # True when the EnforcementCoordinator produced this outcome: it writes its
    # own audit records.
    from_coordinator: bool = field(default=False, repr=False, compare=False)


_REASON_CODE = re.compile(r"[A-Z][A-Z0-9_]{2,63}(?=:|$)")


def _short(value: Any, limit: int = 256) -> Optional[str]:
    return value[:limit] if isinstance(value, str) else None


def _audit_refusals(source: str):
    """Record every refusal an ``execute_with_*`` method makes BEFORE the
    coordinator. Without this an agent could probe scopes, limits and other
    agents' mandates and leave nothing in the audit chain.

    The record holds ids, a reason CODE and the context hash. The full reason
    is left out: it can quote request values and the chain is append-only.

    Not recorded: a caller that is not the agent it names (``AGENT_IDENTITY_*``,
    ``AGENT_PRINCIPAL_MISMATCH``, ``AGENT_TENANT_MISMATCH``). Those are refused
    before any governance state is touched (docs/AGENT_IDENTITY.md).

    A failed write never turns a refusal into anything else."""
    def decorate(method):
        @functools.wraps(method)
        async def wrapper(self, **kw):
            out = await method(self, **kw)
            if out.status != "BLOCKED" or out.from_coordinator:
                return out
            if out.reason.startswith(("AGENT_IDENTITY_", "AGENT_PRINCIPAL_MISMATCH",
                                      "AGENT_TENANT_MISMATCH")):
                return out
            try:
                code = _REASON_CODE.match(out.reason)
                evidence = kw.get(source)
                action = kw.get("action")
                try:
                    context_hash = hash_payload(kw.get("context") or {})
                except Exception:  # noqa: BLE001 - an unhashable context is still recorded
                    context_hash = None
                entry = self.coordinator.audit.append({
                    "kind": "execution_refused", "authority": source,
                    "decision": out.decision or "DENY",
                    "reason_code": code.group(0) if code else "POLICY_REFUSED",
                    # An invalid name is arbitrary caller text: not written.
                    "action": action if action_name_error(action) is None else None,
                    "actor_id": _short(kw.get("actor")), "resource_id": _short(kw.get("resource")),
                    "transaction_id": _short(kw.get("transaction_id")),
                    "idempotency_key": _short(kw.get("idempotency_key")),
                    "tenant_id": _short(kw.get("tenant_id")),
                    "authority_id": (_short(evidence.get(f"{source}_id"))
                                     if isinstance(evidence, dict) else None),
                    "context_hash": context_hash, "policy_hash": self.policy_hash})
                return replace(out, audit_ref=entry["hash"])
            except Exception:  # noqa: BLE001
                _log.error("audit write failed for a refused execution")
                return out
        return wrapper
    return decorate


def _invalid_action(action: Any) -> Optional[ExecOutcome]:
    """R4: an action that violates the action-name contract
    (``mcc_core.action_name``) is refused before anything else: no authority
    evaluation, no token, no idempotency reservation, no actuator call. The
    governed upstreams place the action into the outbound URL, so a name that
    could change the request target never becomes executable authority. The
    name is refused, never rewritten."""
    error = action_name_error(action)
    if error is None:
        return None
    return ExecOutcome("BLOCKED", f"INVALID_ACTION_NAME: {error}", decision="DENY")


class GovernanceService:
    def __init__(
        self,
        *,
        engine: DecisionEngine,
        coordinator: EnforcementCoordinator,
        trust_set: TrustSet,
        revocation_registry: Any,
        approvals: ApprovalService,
        profiles: Optional[ProfileRegistry] = None,
        upstream: Optional[Upstream] = None,
        policy_hash: Optional[str] = None,
        consensus_verifier: Optional[Any] = None,
        challenge_service: Optional[Any] = None,
        pre_execution_control: Optional[PreExecutionControl] = None,
        time_source: Optional[TrustedTimeSource] = None,
        delegation_verifier: Optional[DelegationVerifier] = None,
        integrity_monitor: Optional[Any] = None,
        mandate_tenant_mode: Optional[str] = None,
        delegation_owner_budgets: Optional[Any] = None,
        agent_identity_mode: Optional[str] = None,
    ) -> None:
        # V05: tenant isolation for signed mandates is the default. Legacy
        # (unscoped) acceptance of mandates without a tenant_id claim is an
        # explicit server-side choice only: this argument, or the server's
        # MCC_MANDATE_TENANT_MODE environment setting when the argument is
        # omitted (never a request field). Unset -> strict. An unknown mode
        # refuses to start.
        if mandate_tenant_mode is None:
            import os
            mandate_tenant_mode = (os.environ.get("MCC_MANDATE_TENANT_MODE", "").strip()
                                   or MANDATE_TENANT_STRICT)
        if mandate_tenant_mode not in MANDATE_TENANT_MODES:
            raise ValueError(
                f"mandate_tenant_mode must be one of {MANDATE_TENANT_MODES}, "
                f"got {mandate_tenant_mode!r}")
        # Also covers a mode passed directly by an in-process caller.
        if mandate_tenant_mode == MANDATE_TENANT_LEGACY:
            refuse_legacy_isolation("MCC_MANDATE_TENANT_MODE", mandate_tenant_mode)
        self.mandate_tenant_mode = mandate_tenant_mode
        # V05 (part 2): per-agent identity. Strict by default: every
        # mandate-consuming execution and approval creation needs the
        # TRUSTED AuthenticatedAgent the HTTP layer resolved from a
        # registered credential, and that principal must equal ``actor``
        # and the signed mandate subject. An omitted agent is REFUSED -- it
        # never falls back to trusting ``actor``. ``legacy-shared-key`` is
        # an explicit server-side choice only (this argument, or
        # MCC_AGENT_IDENTITY_MODE when omitted); it provides no protection
        # against within-tenant impersonation.
        if agent_identity_mode is None:
            import os
            agent_identity_mode = (os.environ.get("MCC_AGENT_IDENTITY_MODE", "").strip()
                                   or AGENT_IDENTITY_STRICT)
        if agent_identity_mode not in AGENT_IDENTITY_MODES:
            raise ValueError(
                f"agent_identity_mode must be one of {AGENT_IDENTITY_MODES}, "
                f"got {agent_identity_mode!r}")
        if agent_identity_mode == AGENT_IDENTITY_LEGACY:
            refuse_legacy_isolation("MCC_AGENT_IDENTITY_MODE", agent_identity_mode)
        self.agent_identity_mode = agent_identity_mode
        # The HTTP mounts read the credential registry from here when none is
        # passed explicitly (build_governance_service sets it).
        self.agent_credentials = None
        self.engine = engine
        self.coordinator = coordinator
        # Clock-skew hardening (PR #122 round 3): the SINGLE source of
        # trusted ``now`` this gateway instance resolves per request --
        # see ``mcc_core.trusted_time``. Defaults to this process's own
        # clock (pre-existing behavior) when not configured; opts into a
        # shared, validated Redis clock via build_governance_service's
        # MCC_TIME_TRUST_BACKEND=redis. ``_now()`` below is the only place
        # this service resolves "now" for mandate/trust verification and
        # decision-token issuance -- it never falls back to an unchecked
        # ``time.time()`` when this source cannot vouch for the result.
        self.time_source: TrustedTimeSource = time_source or LocalTimeSource()
        # Optional pre-token Multi-Context Consensus step (None = disabled).
        self.consensus_verifier = consensus_verifier
        # Optional consensus-challenge service: the gateway issues the one-time
        # nonce (None = disabled; clients would supply their own nonce instead).
        self.challenge_service = challenge_service
        # F1: this service issues tenant-scoped challenges and verifies
        # tenant-bound votes, so ITS coordinator must re-check both against
        # the token's signed tenant (never weaker than the service).
        if hasattr(coordinator, "bind_consensus_tenant"):
            coordinator.bind_consensus_tenant = True
        self.trust_set = trust_set
        self.revocation_registry = revocation_registry
        self.approvals = approvals
        self.profiles = profiles or ProfileRegistry.default_pilot()
        self.upstream = upstream
        self.policy_hash = policy_hash
        # PR-2: optional pre-execution attestation Control boundary (None =
        # disabled -> unchanged pre-PR-2 behavior for every action, since no
        # AttestationRequirement can ever be resolved without it configured).
        self.pre_execution_control = pre_execution_control
        # Verifiable Delegation & Intent Binding (planned PR #123 in the
        # roadmap/threat-model; the actual implementation PR number is
        # whatever GitHub assigns, since #123 itself was consumed by the
        # documentation handoff). None = disabled -> execute_with_delegation
        # fails closed with no configured delegation authority. Built from a
        # DEDICATED owner trust root (see delegation.py's module docstring,
        # point 2) -- never the same TrustSet instance as ``self.trust_set``
        # (mandate issuers), so an agent's own key, even if somehow trusted
        # for mandates, can never satisfy delegation verification.
        self.delegation_verifier = delegation_verifier
        # F6: cumulative limits per (tenant, owner, purpose, currency), shared
        # by every delegation of that owner (``DelegationOwnerBudgets``).
        # None: only each delegation's own max_amount counter. Set: a
        # delegation with no matching owner budget is refused.
        self.delegation_owner_budgets = delegation_owner_budgets
        # P2-A3: optional fail-closed audit-integrity ISSUANCE gate (an
        # ``mcc_core.audit_integrity.AuditIntegrityMonitor``; None =
        # disabled -> unchanged pre-P2-A3 behavior for every call site).
        # Independent of, and in addition to, EnforcementCoordinator's own
        # dispatch-boundary check -- see ``_integrity_gate`` below for why
        # both exist.
        self.integrity_monitor = integrity_monitor

    async def _integrity_gate(self) -> "Optional[ExecOutcome]":
        """P2-A3 issuance-boundary gate -- mirrors ``_attestation_gate``'s
        calling convention. Returns an ``ExecOutcome`` (BLOCKED) the caller
        must return immediately, WITHOUT ever calling
        ``DecisionEngine.issue_token``, when audit-chain integrity cannot
        currently be established as HEALTHY. A no-op (returns ``None``)
        when no ``integrity_monitor`` is configured.

        Deliberately a SEPARATE, independent check from
        ``EnforcementCoordinator.enforce()``'s own dispatch-boundary check,
        not a substitute for it: a caller that reaches the coordinator
        directly, bypassing this service entirely, must still be blocked --
        exactly what that other, independently-configured check guarantees.
        Losing either boundary would leave a bypass; this task requires
        both.
        """
        if self.integrity_monitor is None:
            return None
        from mcc_core.audit_integrity import IntegrityState

        state = await self.integrity_monitor.current_state()
        if state == IntegrityState.HEALTHY:
            return None
        return ExecOutcome(
            "BLOCKED",
            f"AUDIT_INTEGRITY_NOT_HEALTHY: audit-chain integrity state is {state.value}; "
            "refusing to issue executable authority; fail-closed",
            decision="DENY",
        )

    async def _attestation_gate(
        self, *, action: str, forward_context: Dict[str, Any], resource: Optional[str],
        attestation: Optional[Dict[str, Any]], now: Optional[int] = None,
    ) -> "tuple[Optional[ExecOutcome], Optional[str]]":
        """Shared PR-2/PR-3 gate. Returns ``(blocked, evidence_digest)``:

        * ``blocked`` is ``None`` when issuance may proceed, or an
          ``ExecOutcome`` (BLOCKED) the caller must return immediately
          without ever calling ``DecisionEngine.issue_token``.
        * ``evidence_digest`` (PR-3) is the trusted digest Control itself
          derived from the exact verified attestation, present if and only
          if a REQUIRED attestation was VERIFIED -- ``None`` when no Control
          boundary is configured, when the action has no configured
          AttestationRequirement (NOT_REQUIRED), and always when ``blocked``
          is not ``None``. This is the single Control operation: the
          attestation is verified here exactly once, and the same result
          that decides ALLOW/BLOCK also supplies the digest -- there is no
          second verification pass to "obtain" it.
        """
        if self.pre_execution_control is None:
            return None, None
        result = await self.pre_execution_control.evaluate(
            action=action, forward_context=forward_context, resource=resource,
            raw_attestation=attestation, policy_hash=self.policy_hash, now=now,
        )
        if result.ok:
            return None, result.evidence_digest
        return ExecOutcome(
            "BLOCKED", f"{result.reason_code.value}: {result.reason}", decision="DENY",
        ), None

    # ---- helpers ----

    async def _now(self) -> int:
        """The single trusted-``now`` resolution point for this service.
        Raises :class:`TimeTrustError` when ``self.time_source`` cannot
        currently vouch for a result -- every caller below catches this and
        fails closed (BLOCKED/denied), never substituting an unchecked
        local clock."""
        return await self.time_source.now()

    def _authority_for(self, mandate: Any, now: int):
        """Resolve the mandate's kid against the trust set and return a
        MandateAuthority bound to exactly that trusted key — or a trust failure
        reason. Distinct trust statuses (unknown/disabled/expired/revoked) are
        reported verbatim; fail-closed."""
        kid = mandate.get("kid") if isinstance(mandate, dict) else None
        resolution = self.trust_set.resolve(kid, now=now)
        if not resolution.ok:
            return None, resolution
        verifier = MandateVerifier(
            trusted_keys={resolution.kid: resolution.public_key},
            revocation_registry=self.revocation_registry,
            # Same shared, validated clock this service itself resolved
            # ``now`` from -- consistent even though ``verify()`` below is
            # always called with an explicit ``now`` (defense-in-depth for
            # any future call site that omits it).
            time_source=self.time_source,
        )
        return MandateAuthority(verifier), resolution

    # ---- mandate operations ----

    async def verify_mandate(
        self, *, mandate: Any, subject: str, action: str,
        resource: Optional[str] = None, policy_hash: Optional[str] = None,
    ) -> VerifyOutcome:
        try:
            now = await self._now()
        except TimeTrustError as exc:
            return VerifyOutcome(False, f"{exc.reason}: {exc.detail}")
        authority, resolution = self._authority_for(mandate, now)
        if authority is None:
            return VerifyOutcome(False, f"{resolution.status.value}: {resolution.reason}")
        result = await authority.verifier.verify(
            mandate, subject=subject, action=action, resource=resource,
            now=now, policy_hash=policy_hash,
        )
        return VerifyOutcome(
            verified=result.ok, reason=result.reason,
            mandate_id=result.mandate_id, issuer_id=resolution.issuer_id,
            constraints=result.constraints if result.ok else None,
        )

    async def revocation_status(self, mandate_id: str) -> str:
        return (await self.revocation_registry.check(mandate_id)).value

    async def revoke_mandate(self, mandate_id: str) -> bool:
        return await self.revocation_registry.revoke(mandate_id)

    @_audit_refusals("mandate")
    async def execute_with_mandate(
        self, *, mandate: Any, actor: str, action: str, resource: Optional[str],
        context: Dict[str, Any], transaction_id: Optional[str] = None,
        idempotency_key: Optional[str] = None, tenant_id: Optional[str] = None,
        headers: Optional[Dict[str, str]] = None,
        extra_auth_claims: Optional[Dict[str, Any]] = None,
        attestation: Optional[Dict[str, Any]] = None,
        agent: Optional[AuthenticatedAgent] = None,
    ) -> ExecOutcome:
        rejected = _invalid_action(action)
        if rejected is not None:
            return rejected
        # V05 (part 2): the authenticated principal must BE the actor -- in
        # this tenant -- before anything else happens: no authority
        # evaluation, token, approval consumption, reservation, audit record
        # or actuator call.
        identity_error = agent_identity_error(agent, tenant_id=tenant_id, actor=actor,
                                              mode=self.agent_identity_mode)
        if identity_error is not None:
            return ExecOutcome("BLOCKED", identity_error, decision="DENY")
        try:
            now = await self._now()
        except TimeTrustError as exc:
            return ExecOutcome("BLOCKED", f"{exc.reason}: {exc.detail}", decision="DENY")
        authority, resolution = self._authority_for(mandate, now)
        if authority is None:
            return ExecOutcome("BLOCKED", f"{resolution.status.value}: {resolution.reason}",
                               decision="DENY")

        # Canonicalize via the action profile (domain-specific shape stays in the
        # profile, never in this layer).
        try:
            profile = self.profiles.for_action(action)
            canonical = profile.canonical_payload(context)
        except ProfileError as exc:
            return ExecOutcome("BLOCKED", f"PROFILE_ERROR: {exc}", decision="DENY")

        decision = await authority.authorize(
            mandate, subject=actor, action=action, resource=resource,
            context=canonical, now=now, policy_hash=self.policy_hash,
        )
        if decision.verdict not in (Verdict.ALLOW, Verdict.CONSTRAIN):
            return ExecOutcome("BLOCKED", decision.reason, decision=decision.verdict.value)

        # V05: tenant binding. Only now, after authorize() has verified the
        # signature, is the tenant_id claim issuer-asserted. It must equal
        # THIS call's trusted tenant: the authenticated HTTP mount's
        # server-side tenant, never a request field. Covers standing and
        # approval-minted mandates on every route that consumes a mandate
        # (/mandates/execute and, via execute_with_approval,
        # /approvals/{id}/execute). Refused before any token, reservation,
        # pre_actuation record or actuator call.
        tenant_error = mandate_tenant_error(mandate, tenant_id=tenant_id,
                                            mode=self.mandate_tenant_mode)
        if tenant_error is not None:
            return ExecOutcome("BLOCKED", tenant_error, decision="DENY")

        # V05 (part 2): and the SIGNED subject -- issuer-asserted, read only
        # after the signature verified -- must be that same authenticated
        # principal. (authorize() already compared subject with actor; this
        # binds the mandate to the authenticated agent directly.)
        if agent is not None and (not isinstance(mandate, dict)
                                  or mandate.get("subject") != agent.principal_id):
            return ExecOutcome("BLOCKED", "AGENT_SUBJECT_MISMATCH: mandate not issued to "
                               "the authenticated agent", decision="DENY")

        # The EXACT final payload that would be executable -- after any
        # mandate CONSTRAIN rewrite. This, not the pre-constraint proposal, is
        # what an attestation must bind to (PR-2 exact-payload rule).
        forward_context = decision.forward_context or canonical

        # PR-2: no executable authority without required, valid attestation --
        # evaluated against the exact forward_context, BEFORE any token is
        # issued. A no-op when unconfigured or the action has no requirement.
        # PR-3: the same Control call also yields the trusted evidence_digest
        # for a VERIFIED required attestation (None otherwise).
        integrity_blocked = await self._integrity_gate()
        if integrity_blocked is not None:
            return integrity_blocked

        blocked, evidence_digest = await self._attestation_gate(
            action=action, forward_context=forward_context, resource=resource,
            attestation=attestation, now=now,
        )
        if blocked is not None:
            return blocked

        # Round 25 remediation — defense-in-depth only (see
        # ``_missing_logical_operation_id``): the coordinator itself is the
        # authoritative, unavoidable enforcement point for this invariant.
        if _missing_logical_operation_id(idempotency_key):
            return ExecOutcome(
                "BLOCKED",
                "MISSING_LOGICAL_OPERATION_ID: a valid, non-empty idempotency_key "
                "is required for protected execution; fail-closed",
                decision=decision.verdict.value,
            )

        # PR #105 remediation — defense-in-depth only (see
        # ``_missing_tenant_id``): the coordinator itself is the
        # authoritative, unavoidable enforcement point for this invariant.
        # ``tenant_id`` MUST already be the trusted server-side/authenticated
        # identity the HTTP layer (``governance_api.py``) resolved from the
        # caller's credential -- this method never derives, infers, or
        # accepts one from a request-body/payload field.
        if _missing_tenant_id(tenant_id):
            return ExecOutcome(
                "BLOCKED",
                "MISSING_TENANT_IDENTITY: a valid, non-empty tenant_id "
                "is required for protected execution; fail-closed",
                decision=decision.verdict.value,
            )

        # R1 remediation -- approval-derived authority is bound to the exact
        # approved operation on EVERY route that reaches this method
        # (``/mandates/execute`` and ``/approvals/{id}/execute`` alike).
        # ``decision.approval_binding`` comes only from the verified, signed
        # mandate (MandateVerifier); it is never taken from the caller's
        # choice of route or from ``extra_auth_claims``.
        binding = decision.approval_binding
        if binding is not None:
            if binding["action_hash"] != hash_action(action):
                return ExecOutcome(
                    "BLOCKED", "APPROVAL_ACTION_MISMATCH: approval not for this action",
                    decision="DENY",
                )
            if binding["payload_hash"] is None or binding["payload_hash"] != hash_payload(forward_context):
                # The EXACT final executable payload (after any CONSTRAIN
                # rewrite) must be the one the human approved: amount,
                # currency, recipient, or any other field changed -> DENY.
                return ExecOutcome(
                    "BLOCKED", "APPROVAL_PAYLOAD_MISMATCH: approval not for this payload",
                    decision="DENY",
                )
            if self.approvals is None or getattr(self.coordinator, "approvals", None) is None:
                return ExecOutcome(
                    "BLOCKED",
                    "APPROVAL_CONSUMPTION_UNAVAILABLE: approval-minted mandate cannot be "
                    "consumed single-use by this gateway; fail-closed",
                    decision="DENY",
                )
            if binding["transaction_id"] != transaction_id:
                return ExecOutcome(
                    "BLOCKED", "TRANSACTION_MISMATCH: approval not for this transaction",
                    decision="DENY",
                )
            claimed = (extra_auth_claims or {}).get("approval_id")
            if claimed is not None and claimed != binding["approval_id"]:
                return ExecOutcome(
                    "BLOCKED", "APPROVAL_ID_MISMATCH: approval claim does not match the "
                    "signed approval mandate; fail-closed",
                    decision="DENY",
                )

        # Total spend under this mandate, unless the server has its own
        # cumulative limit for the action. An approval is single-use anyway.
        budget = None
        limits = self.coordinator.velocity_limits_for(action)
        if binding is None and not any(limit.max_amount is not None for limit in limits):
            budget = mandate_budget(mandate, forward_context)
        if budget is not None:
            spent = await self.coordinator.velocity.reserve(*budget)
            if not spent.ok:
                return ExecOutcome("BLOCKED", f"MANDATE_BUDGET_EXCEEDED: {spent.reason}",
                                   decision="DENY")

        auth_claims = dict(profile.auth_claims(forward_context))
        if extra_auth_claims:
            auth_claims.update(extra_auth_claims)
        if agent is not None:
            # F2: the coordinator re-checks this credential right before dispatch.
            auth_claims["credential_id"] = agent.credential_id
        if binding is not None:
            # Set LAST so nothing can override or drop it: the coordinator
            # atomically consumes this approval (single-use, state, and
            # action/transaction/payload binding) before any actuation.
            auth_claims["approval_id"] = binding["approval_id"]
        token = self.engine.issue_token(
            verdict=decision.verdict.value, subject=actor, action=action,
            payload=forward_context, constraints=decision.constraints,
            transaction_id=transaction_id, idempotency_key=idempotency_key,
            tenant_id=tenant_id, actor_id=actor, resource_id=resource,
            auth_claims=auth_claims, mandate_id=decision.mandate_id,
            evidence_digest=evidence_digest, now=now,
            # PR #122 round 6, Finding 1: never let the issued token outlive
            # the mandate (or, via execute_with_approval, the approval-
            # minted mandate) that authorized it -- see
            # MandateAuthorityDecision.mandate_exp / issue_token's max_exp.
            max_exp=decision.mandate_exp,
        )
        # PR-3: the exact raw evidence artifact (when this token is
        # evidence-bound) follows the token down the SAME governed execution
        # path, to be checked by ExecutionGate against evidence_digest --
        # never a second, separate execution route.
        result = await self._run(token, action, forward_context, actor, resource,
                                 transaction_id, headers, tenant_id=tenant_id, evidence=attestation)
        if budget is not None and result.status == ActuationStatus.BLOCKED.value:
            # Nothing was sent. An UNKNOWN outcome keeps its share of the budget.
            await self.coordinator.velocity.release(*budget, now=spent.now)
        return result

    # ---- Verifiable Delegation & Intent Binding ----

    @_audit_refusals("delegation")
    async def execute_with_delegation(
        self, *, delegation: Any, actor: str, action: str, resource: Optional[str],
        purpose: str, context: Dict[str, Any], transaction_id: Optional[str] = None,
        idempotency_key: Optional[str] = None, tenant_id: Optional[str] = None,
        headers: Optional[Dict[str, str]] = None,
        extra_auth_claims: Optional[Dict[str, Any]] = None,
        attestation: Optional[Dict[str, Any]] = None,
        agent: Optional[AuthenticatedAgent] = None,
    ) -> ExecOutcome:
        """Execute under a signed owner-to-agent :mod:`mcc_core.delegation`,
        through the SAME one governed execution path every other authority
        source uses (``self._run()`` -> ``EnforcementCoordinator.enforce()``)
        -- no second execution route, no changes to the coordinator itself.

        ``purpose`` is a TRUSTED, server-resolved parameter, exactly like
        ``tenant_id`` below -- never read from the agent-supplied ``context``
        (an agent must not be able to freely assert which delegated purpose
        its own proposal falls under).

        The recipient, currency, and amount ``DelegationAuthority`` checks
        against are deliberately NOT separate parameters here: they are
        read from ``canonical`` -- the SAME canonicalized payload that
        becomes ``forward_context`` and is bound into the token's
        ``payload_hash`` below. Accepting them as independent arguments
        would let a caller assert one (in-scope) value to the authority
        while the actual executed payload carried another -- exactly the
        T-03 payload-substitution risk this module exists to close. This
        currently requires the resolved action profile to be payment-shaped
        (``beneficiary_id``/``amount``/``currency`` -- see
        ``mcc_core.profiles.PaymentProfile``); a delegation for a non-
        payment action profile has no recipient/amount/currency to check
        and is out of this module's scope.
        """
        rejected = _invalid_action(action)
        if rejected is not None:
            return rejected
        # F6 recipient binding: the authenticated principal must BE the actor
        # (and DelegationAuthority then requires delegation subject == actor),
        # in this tenant, before any verification, reservation or token.
        # Before F6 ``actor`` was whatever the caller passed: anyone reaching
        # this method with a copy of another agent's delegation could name
        # that agent as actor.
        identity_error = agent_identity_error(agent, tenant_id=tenant_id, actor=actor,
                                              mode=self.agent_identity_mode)
        if identity_error is not None:
            return ExecOutcome("BLOCKED", identity_error, decision="DENY")
        if self.delegation_verifier is None:
            return ExecOutcome(
                "BLOCKED", "delegation authority not configured; fail-closed", decision="DENY",
            )
        try:
            now = await self._now()
        except TimeTrustError as exc:
            return ExecOutcome("BLOCKED", f"{exc.reason}: {exc.detail}", decision="DENY")

        try:
            profile = self.profiles.for_action(action)
            canonical = profile.canonical_payload(context)
        except ProfileError as exc:
            return ExecOutcome("BLOCKED", f"PROFILE_ERROR: {exc}", decision="DENY")

        recipient = canonical.get("beneficiary_id")
        currency = canonical.get("currency")
        amount = canonical.get("amount")

        authority = DelegationAuthority(self.delegation_verifier)
        decision = await authority.authorize(
            delegation, subject=actor, tenant_id=tenant_id or "", action=action,
            resource=resource, recipient=recipient, currency=currency, amount=amount,
            purpose=purpose, now=now, policy_hash=self.policy_hash,
        )
        if decision.verdict != Verdict.ALLOW:
            return ExecOutcome("BLOCKED", decision.reason, decision=decision.verdict.value)

        integrity_blocked = await self._integrity_gate()
        if integrity_blocked is not None:
            return integrity_blocked

        blocked, evidence_digest = await self._attestation_gate(
            action=action, forward_context=canonical, resource=resource,
            attestation=attestation, now=now,
        )
        if blocked is not None:
            return blocked

        if _missing_logical_operation_id(idempotency_key):
            return ExecOutcome(
                "BLOCKED",
                "MISSING_LOGICAL_OPERATION_ID: a valid, non-empty idempotency_key "
                "is required for protected execution; fail-closed",
                decision=decision.verdict.value,
            )
        if _missing_tenant_id(tenant_id):
            return ExecOutcome(
                "BLOCKED",
                "MISSING_TENANT_IDENTITY: a valid, non-empty tenant_id "
                "is required for protected execution; fail-closed",
                decision=decision.verdict.value,
            )

        # Atomic, cumulative spend reservation -- BEFORE any token is issued,
        # so a budget breach never reaches the coordinator or the actuator.
        # Reuses EnforcementCoordinator's own VelocityRegistry instance (the
        # SAME atomic Redis-Lua primitive PR #122 already proved safe
        # against transaction splitting and cross-instance races); no
        # parallel accounting system is introduced. Deliberately never
        # passes an explicit ``now=`` (see ``_run()``'s own rationale,
        # just below -- InMemoryVelocityRegistry's window bookkeeping is
        # monotonic-clock based and must never be threaded a wall-clock
        # value from here).
        velocity = self.coordinator.velocity
        limit = delegation_velocity_limit(delegation)
        vel_descriptor = delegation_velocity_descriptor(
            delegation, amount=amount, currency=currency, recipient=recipient,
        )
        owner_budget = None
        if self.delegation_owner_budgets is not None:
            owner_budget = self.delegation_owner_budgets.budget_for(delegation, purpose=purpose)
            if owner_budget is None:
                return ExecOutcome(
                    "BLOCKED", "OWNER_BUDGET_UNDEFINED: no owner-scope budget for this "
                    "tenant/owner/purpose/currency; fail-closed", decision="DENY")
        vel_outcome = await velocity.reserve(limit, vel_descriptor)
        if not vel_outcome.ok:
            return ExecOutcome("BLOCKED", vel_outcome.reason, decision="DENY")
        owner_limit = owner_descriptor = owner_outcome = None
        if owner_budget is not None:
            # F6: the same amount also counts against the owner's shared
            # budget. Refused there -> the delegation's own reservation is
            # released (nothing was issued or sent).
            owner_limit = self.delegation_owner_budgets.limit(owner_budget)
            owner_descriptor = self.delegation_owner_budgets.descriptor(
                delegation, purpose=purpose, amount=amount, recipient=recipient)
            owner_outcome = await velocity.reserve(owner_limit, owner_descriptor)
            if not owner_outcome.ok:
                await velocity.release(limit, vel_descriptor, now=vel_outcome.now)
                return ExecOutcome("BLOCKED", f"OWNER_BUDGET_EXCEEDED: {owner_outcome.reason}",
                                   decision="DENY")

        auth_claims = dict(profile.auth_claims(canonical))
        auth_claims["delegation_id"] = decision.delegation_id
        auth_claims["purpose"] = purpose
        if extra_auth_claims:
            auth_claims.update(extra_auth_claims)
        token = self.engine.issue_token(
            verdict=Verdict.ALLOW.value, subject=actor, action=action, payload=canonical,
            transaction_id=transaction_id, idempotency_key=idempotency_key,
            tenant_id=tenant_id, actor_id=actor, resource_id=resource,
            auth_claims=auth_claims, mandate_id=decision.delegation_id,
            evidence_digest=evidence_digest, now=now,
            # Never let the issued token outlive the delegation that
            # authorized it -- the same max_exp clamp PR #122 round 6
            # applies to mandates (see DecisionEngine.issue_token).
            max_exp=decision.delegation_exp,
        )
        result = await self._run(token, action, canonical, actor, resource, transaction_id,
                                 headers, tenant_id=tenant_id, evidence=attestation)
        if result.status == ActuationStatus.BLOCKED.value:
            # Pre-dispatch failure: no external effect occurred (the
            # coordinator's own fail-closed ordering guarantees this), so
            # releasing the reservation is safe and lets a legitimate retry
            # proceed without permanently losing that budget. Passes back
            # the EXACT now vel_outcome.reserve() stored the reservation
            # under (never a freshly re-resolved one) -- see
            # VelocityOutcome.now's docstring for why a mismatched now
            # silently fails to find the event to release.
            await velocity.release(limit, vel_descriptor, now=vel_outcome.now)
            if owner_outcome is not None:
                await velocity.release(owner_limit, owner_descriptor, now=owner_outcome.now)
        # A durable EXECUTION_FAILED/UNKNOWN outcome deliberately does NOT
        # release the reservation: the external side effect may have
        # happened, and releasing budget here could let a genuine double-
        # spend occur if the operation actually succeeded despite the
        # ambiguous result -- mirroring the EXECUTED-vs-UNKNOWN distinction
        # EnforcementCoordinator itself already enforces for idempotency
        # and dispatch ownership.
        return result

    # ---- approval operations (ESCALATE loop) ----

    async def create_approval(
        self, *, actor: str, action: str, resource: Optional[str] = None,
        transaction_id: Optional[str] = None, policy_hash: Optional[str] = None,
        payload_hash: Optional[str] = None, constraints: Optional[Dict[str, Any]] = None,
        ttl_seconds: Optional[int] = None, tenant_id: Optional[str] = None,
        payload: Optional[Dict[str, Any]] = None,
        agent: Optional[AuthenticatedAgent] = None,
    ) -> Dict[str, Any]:
        # R4: an approval for an unusable action name is refused up front
        # (ActionNameError, a ValueError) -- it could never execute.
        validate_action_name(action)
        # V05 (part 2): an agent may only request approval for ITSELF. The
        # approval mandate is minted for the request's actor, so letting a
        # caller name another agent here would let it obtain authority in
        # that agent's name upstream of execution. Refused before any record.
        identity_error = agent_identity_error(agent, tenant_id=tenant_id, actor=actor,
                                              mode=self.agent_identity_mode)
        if identity_error is not None:
            raise AgentIdentityError(identity_error)
        # An omitted policy binding means "the policy in force here", never
        # "any policy": the requester must not be able to opt its approval out
        # of the policy-version check by leaving the field empty.
        if policy_hash is None:
            policy_hash = self.policy_hash
        request_id = await self.approvals.request(
            actor=actor, action=action, resource=resource, transaction_id=transaction_id,
            policy_hash=policy_hash, payload_hash=payload_hash, constraints=constraints,
            ttl_seconds=ttl_seconds, tenant_id=tenant_id, payload=payload,
        )
        rec = await self.approvals.get(request_id)
        return {"request_id": request_id, "state": rec.state}

    async def get_approval(self, request_id: str) -> Optional[Dict[str, Any]]:
        rec = await self.approvals.get(request_id)
        if rec is None:
            return None
        # Non-sensitive view (hashes are not secrets; no key material).
        return {
            "request_id": rec.request_id, "state": rec.state, "actor": rec.actor,
            "action": rec.action, "resource": rec.resource,
            "transaction_id": rec.transaction_id, "created_at": rec.created_at,
            "expires_at": rec.expires_at,
        }

    async def review_approval(self, request_id: str) -> Optional[Dict[str, Any]]:
        """The full stored operation plus its review digest. Contains the raw
        payload: operator boundary only, never the agent-facing status view."""
        return await self.approvals.review(request_id)

    async def approve(self, request_id: str, *,
                      review_digest: Optional[str] = None,
                      operator: Optional[str] = None) -> Optional[Dict[str, Any]]:
        """Human approval mints a scoped, signed, single-use approval mandate.
        It does not execute anything. Raises ``ApprovalReviewError`` when the
        review digest is wrong, or missing while required."""
        return await self.approvals.approve(
            request_id, review_digest=review_digest, operator=operator)

    async def deny(self, request_id: str, *, operator: Optional[str] = None) -> bool:
        return await self.approvals.deny(request_id, operator=operator)

    async def invalidate(self, request_id: str, *, operator: Optional[str] = None) -> bool:
        return await self.approvals.invalidate(request_id, operator=operator)

    async def execute_with_approval(
        self, *, mandate: Any, actor: str, action: str, resource: Optional[str],
        context: Dict[str, Any], transaction_id: Optional[str] = None,
        idempotency_key: Optional[str] = None, tenant_id: Optional[str] = None,
        attestation: Optional[Dict[str, Any]] = None,
        agent: Optional[AuthenticatedAgent] = None,
    ) -> ExecOutcome:
        """Re-evaluate against the approval mandate and execute through the one
        coordinator path. The token carries the approval_id, so the coordinator
        consumes the approval single-use at actuation. (Since the R1
        remediation, ``execute_with_mandate`` derives and enforces that same
        binding from the signed mandate itself, so presenting an approval
        mandate on the plain mandate route is equally bound.) Delegates to
        ``execute_with_mandate``, so the PR-2 attestation gate applies here too
        -- there is exactly one place that calls ``issue_token`` for either."""
        approval_id = mandate.get("approval_id") if isinstance(mandate, dict) else None
        return await self.execute_with_mandate(
            mandate=mandate, actor=actor, action=action, resource=resource,
            context=context, transaction_id=transaction_id, idempotency_key=idempotency_key,
            tenant_id=tenant_id,
            extra_auth_claims={"approval_id": approval_id} if approval_id else None,
            attestation=attestation, agent=agent,
        )

    # ---- consensus challenge (gateway-issued one-time nonce) ----

    async def issue_challenge(
        self, *, action: str, actor: str, resource: Optional[str],
        context: Dict[str, Any], ttl_seconds: Optional[int] = None,
        tenant_id: Optional[str] = None, agent: Optional[AuthenticatedAgent] = None,
    ) -> Dict[str, Any]:
        """Mint a single-use consensus challenge bound to the canonical payload.
        The gateway owns the nonce; the client receives it (plus the binding) to
        gather evaluator votes. Fail-closed if no challenge service / profile.

        F1: the authenticated agent must BE ``actor`` in ``tenant_id`` (strict
        mode refuses an omitted agent). The challenge records the
        server-resolved tenant and the authenticated principal, so it cannot
        later be used by, or on behalf of, anyone else. Refused before any
        challenge is created (``{"error", "identity_error": True}``)."""
        identity_error = agent_identity_error(agent, tenant_id=tenant_id, actor=actor,
                                              mode=self.agent_identity_mode)
        if identity_error is not None:
            return {"error": identity_error, "identity_error": True}
        if _missing_tenant_id(tenant_id):
            return {"error": "MISSING_TENANT_IDENTITY: a valid, non-empty tenant_id is "
                             "required to issue a consensus challenge; fail-closed"}
        if self.challenge_service is None:
            return {"error": "challenge service not configured; fail-closed"}
        profile = self.profiles.for_action(action)          # may raise ProfileError
        canonical = profile.canonical_payload(context)
        rec = await self.challenge_service.issue(
            action=action, actor=actor, resource=resource,
            payload_hash=hash_payload(canonical), policy_hash=self.policy_hash,
            ttl_seconds=ttl_seconds, tenant_id=tenant_id,
            principal_id=agent.principal_id if agent is not None else None,
        )
        return rec.public_view()

    # ---- multi-context consensus (pre-token authority step) ----

    def _consensus(self, votes, action, context, actor, resource=None, nonce=None, now=None,
                   tenant_id=None):
        profile = self.profiles.for_action(action)
        canonical = profile.canonical_payload(context)  # may raise ProfileError
        # F1: every counted vote must be signed for this server-resolved
        # tenant ("" when absent -> no vote can match; fail-closed).
        result = self.consensus_verifier.verify(
            votes, action=action, payload=canonical, actor=actor,
            resource=resource, policy_hash=self.policy_hash, nonce=nonce, now=now,
            tenant_id=tenant_id or "")
        return profile, canonical, result

    async def verify_consensus(self, *, votes, action, context, actor,
                               resource=None, nonce=None, tenant_id: Optional[str] = None,
                               agent: Optional[AuthenticatedAgent] = None) -> Dict[str, Any]:
        # F1: a consensus check FOR ``actor`` is an identity-bound request.
        identity_error = agent_identity_error(agent, tenant_id=tenant_id, actor=actor,
                                              mode=self.agent_identity_mode)
        if identity_error is not None:
            return {"verdict": "DENY", "reason": identity_error, "agreement": 0,
                    "threshold": 0, "evaluators": [], "rejected_votes": 0,
                    "identity_error": True}
        if self.consensus_verifier is None:
            return {"verdict": "DENY", "reason": "consensus not configured; fail-closed",
                    "agreement": 0, "threshold": 0, "evaluators": [], "rejected_votes": 0}
        try:
            now = await self._now()
        except TimeTrustError as exc:
            return {"verdict": "DENY", "reason": f"{exc.reason}: {exc.detail}", "agreement": 0,
                    "threshold": 0, "evaluators": [], "rejected_votes": 0}
        try:
            _, _, result = self._consensus(votes, action, context, actor, resource, nonce, now,
                                           tenant_id=tenant_id)
        except ProfileError as exc:
            return {"verdict": "DENY", "reason": f"PROFILE_ERROR: {exc}", "agreement": 0,
                    "threshold": 0, "evaluators": [], "rejected_votes": 0}
        return {"verdict": result.verdict.value, "reason": result.reason,
                "agreement": result.agreement, "threshold": result.threshold,
                "evaluators": result.allow_evaluators, "rejected_votes": result.rejected_votes}

    @_audit_refusals("consensus")
    async def execute_with_consensus(
        self, *, votes, actor: str, action: str, resource: Optional[str],
        context: Dict[str, Any], transaction_id: Optional[str] = None,
        idempotency_key: Optional[str] = None, tenant_id: Optional[str] = None,
        nonce: Optional[str] = None,
        challenge_id: Optional[str] = None, attestation: Optional[Dict[str, Any]] = None,
        agent: Optional[AuthenticatedAgent] = None,
    ) -> ExecOutcome:
        """Require N-of-M independent signed evaluators to agree — bound to the
        exact action/actor/payload/resource/policy/nonce — then issue the token
        (carrying that same nonce) and run the one coordinator path, which
        re-verifies consensus before any actuation. No consensus -> no token,
        and a token with no/invalid consensus never actuates.

        When ``challenge_id`` is supplied, the gateway-issued challenge is the
        authority for the nonce: it is resolved and re-bound here (unknown or
        expired -> fail closed), its nonce is used to verify the votes and issue
        the token, and the coordinator consumes it single-use before actuation.

        F1: the authenticated agent must BE ``actor`` in ``tenant_id`` (strict
        mode refuses an omitted agent); the challenge must have been issued for
        this tenant and principal; every counted vote must be signed for this
        tenant. All refused before any token, challenge consumption,
        reservation, audit record or actuator call."""
        rejected = _invalid_action(action)
        if rejected is not None:
            return rejected
        identity_error = agent_identity_error(agent, tenant_id=tenant_id, actor=actor,
                                              mode=self.agent_identity_mode)
        if identity_error is not None:
            return ExecOutcome("BLOCKED", identity_error, decision="DENY")
        try:
            now = await self._now()
        except TimeTrustError as exc:
            return ExecOutcome("BLOCKED", f"{exc.reason}: {exc.detail}", decision="DENY")
        if self.consensus_verifier is None:
            return ExecOutcome("BLOCKED", "consensus not configured; fail-closed", decision="DENY")

        auth_claims_extra: Dict[str, Any] = {}
        if challenge_id is not None:
            if self.challenge_service is None:
                return ExecOutcome("BLOCKED", "challenge service not configured; fail-closed",
                                   decision="DENY")
            rec = await self.challenge_service.get(challenge_id)
            if rec is None:
                return ExecOutcome("BLOCKED", "UNKNOWN_CHALLENGE: not found", decision="DENY")
            if rec.state != "ISSUED":
                return ExecOutcome("BLOCKED", f"CHALLENGE_NOT_OPEN: state {rec.state}",
                                   decision="DENY")
            # F1: only the tenant + principal the challenge was issued to.
            binding_error = challenge_identity_error(
                rec, tenant_id=tenant_id, actor=actor,
                principal_id=agent.principal_id if agent is not None else None)
            if binding_error is None and agent is not None and rec.principal_id is None:
                binding_error = ("CHALLENGE_PRINCIPAL_MISMATCH: challenge was not issued to an "
                                 "individually authenticated agent")
            if binding_error is not None:
                return ExecOutcome("BLOCKED", binding_error, decision="DENY")
            # The gateway-issued nonce is authoritative; ignore any client nonce.
            nonce = rec.nonce
            auth_claims_extra["challenge_id"] = challenge_id

        try:
            profile, canonical, result = self._consensus(votes, action, context, actor, resource,
                                                         nonce, now, tenant_id=tenant_id)
        except ProfileError as exc:
            return ExecOutcome("BLOCKED", f"PROFILE_ERROR: {exc}", decision="DENY")
        if not result.ok:
            return ExecOutcome("BLOCKED", result.reason, decision=result.verdict.value)

        # Consensus carries no mandate CONSTRAIN rewrite step, so the exact
        # final payload is simply the canonicalized one -- still resolved via
        # the action profile, never the raw caller-supplied context.
        integrity_blocked = await self._integrity_gate()
        if integrity_blocked is not None:
            return integrity_blocked

        blocked, evidence_digest = await self._attestation_gate(
            action=action, forward_context=canonical, resource=resource,
            attestation=attestation, now=now,
        )
        if blocked is not None:
            return blocked

        # Round 25 remediation — defense-in-depth only; see
        # ``_missing_logical_operation_id`` / execute_with_mandate.
        if _missing_logical_operation_id(idempotency_key):
            return ExecOutcome(
                "BLOCKED",
                "MISSING_LOGICAL_OPERATION_ID: a valid, non-empty idempotency_key "
                "is required for protected execution; fail-closed",
                decision=result.verdict.value,
            )

        # PR #105 remediation — defense-in-depth only; see
        # ``_missing_tenant_id`` / execute_with_mandate.
        if _missing_tenant_id(tenant_id):
            return ExecOutcome(
                "BLOCKED",
                "MISSING_TENANT_IDENTITY: a valid, non-empty tenant_id "
                "is required for protected execution; fail-closed",
                decision=result.verdict.value,
            )

        auth_claims = dict(profile.auth_claims(canonical))
        auth_claims["consensus"] = result.summary()
        auth_claims.update(auth_claims_extra)
        if agent is not None:
            # F2: the coordinator re-checks this credential right before dispatch.
            auth_claims["credential_id"] = agent.credential_id
        token = self.engine.issue_token(
            verdict="ALLOW", subject=actor, action=action, payload=canonical,
            transaction_id=transaction_id, idempotency_key=idempotency_key,
            tenant_id=tenant_id, actor_id=actor, resource_id=resource,
            auth_claims=auth_claims, nonce=nonce,
            evidence_digest=evidence_digest, now=now)
        return await self._run(token, action, canonical, actor, resource, transaction_id, None,
                               tenant_id=tenant_id, consensus_votes=votes, evidence=attestation)

    # ---- the one governed execution path ----

    async def _run(self, token, action, forward_context, actor, resource,
                   transaction_id, headers, tenant_id=None, consensus_votes=None,
                   evidence: Optional[Dict[str, Any]] = None) -> ExecOutcome:
        # R4 defense in depth: every execute path converges here, BEFORE the
        # coordinator (so before any idempotency reservation, velocity
        # reservation, audit pre_actuation record or actuator call).
        rejected = _invalid_action(action)
        if rejected is not None:
            return rejected

        async def executor():
            if self.upstream is None:
                raise RuntimeError("no upstream configured")
            return await self.upstream(action, forward_context)

        # Deliberately NEVER pass ``now=`` into ``coordinator.enforce()``
        # here (see tests/test_velocity.py::
        # test_no_production_call_site_passes_an_explicit_now_to_velocity_
        # reserve): that single parameter also reaches
        # ``VelocityRegistry.reserve()``, and ``InMemoryVelocityRegistry``
        # deliberately uses ``time.monotonic()`` (not epoch time) for its
        # window bookkeeping -- a wall-clock ``now`` threaded in from here
        # would be silently incomparable to it. The gate's token-validity
        # check and ``ApprovalService.consume()`` each resolve their own
        # trusted ``now`` independently instead (``ExecutionGate``'s own
        # ``time_source``; ``ApprovalService.time_source`` -- see
        # ``trusted_time.py``), which keeps this invariant intact while
        # still closing the clock-skew gap in each of those components.
        result = await self.coordinator.enforce(
            token=token, action=action, payload=forward_context, executor=executor,
            request_binding={"actor_id": actor, "resource_id": resource,
                             "transaction_id": transaction_id, "tenant_id": tenant_id},
            consensus_votes=consensus_votes, evidence=evidence,
        )
        status = (ActuationStatus.EXECUTED if result.status == ActuationStatus.EXECUTED
                  else result.status)
        return ExecOutcome(
            status=result.status.value, reason=result.reason,
            decision=result.decision.value if result.decision else None,
            audit_ref=result.audit_ref, execution=result.execution,
            from_coordinator=True,
        )
