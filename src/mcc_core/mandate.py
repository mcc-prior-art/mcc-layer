"""Signed, revocable mandates — a cryptographically verifiable authority object.

A mandate is *not* an identity and *not* an execution decision token. It is a
standing, Ed25519-signed grant from an issuer to a subject: "this subject may
take these actions on these resources, within these constraints, for this
window." The decision engine consumes a *verified* mandate and binds its
``mandate_id`` into the issued decision token, so the authority that justified
the token is auditable and revocable.

Domain-neutral by construction: a mandate speaks only of generic action and
resource *scopes* (glob patterns) and an opaque ``constraints`` map. It knows
nothing about payments, robots, or infrastructure.

Fail-closed: a mandate that is missing, malformed, expired, not-yet-valid,
signed by an untrusted key, mismatched in subject/action/resource/policy, or
revoked yields no authority. When a mandate requires a revocation check and the
revocation service cannot answer, that is also a denial — never a silent
"assume active".
"""

from __future__ import annotations

import asyncio
import os
import time
import uuid
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, List, Mapping, Optional

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from .signing import SigningKey, canonical_bytes, verify_token
from .trusted_time import LocalTimeSource, TimeTrustError, TrustedTimeSource

REQUIRED_FIELDS = (
    "mandate_id", "issuer", "subject", "action_scope", "resource_scope",
    "constraints", "nbf", "exp", "iat", "revocation_required",
)

DEFAULT_OP_TIMEOUT_SECONDS = 0.5


def issue_mandate(
    signing_key: SigningKey,
    *,
    issuer: str,
    subject: str,
    action_scope: List[str],
    resource_scope: List[str],
    constraints: Optional[Dict[str, Any]] = None,
    not_before: int,
    not_after: int,
    issued_at: Optional[int] = None,
    revocation_required: bool = False,
    policy_hash: Optional[str] = None,
    mandate_id: Optional[str] = None,
    extra: Optional[Dict[str, Any]] = None,
    tenant_id: Optional[str] = None,
) -> Dict[str, Any]:
    """Issue a signed mandate. The issuer's ``signing_key`` carries the kid that
    a verifier must trust. ``policy_hash`` binds the mandate to a policy version;
    a gateway refuses one without it. An empty ``resource_scope`` grants no
    resource (``["*"]`` grants all). ``extra`` adds further signature-covered claims
    (e.g. an approval's action_hash / transaction_id) without changing the
    universal verification path, which ignores unknown fields."""
    # R3 note: this low-level signing primitive deliberately does NOT refuse
    # unsupported constraints -- any external issuer can sign anything, and a
    # mandate signed before R3 already exists. The authoritative check is
    # MandateVerifier (every mandate route), which rejects an invalid set as
    # MALFORMED_MANDATE_CONSTRAINTS. Issuers can pre-check with
    # mcc_core.authority.validate_constraints(). Authority MCC-Core mints
    # itself (approvals, config policy) is validated at creation.
    iat = int(issued_at if issued_at is not None else time.time())
    claims = {
        "mandate_id": mandate_id or f"mdt-{uuid.uuid4().hex}",
        "issuer": issuer,
        "subject": subject,
        "action_scope": list(action_scope),
        "resource_scope": list(resource_scope),
        "constraints": dict(constraints or {}),
        "iat": iat,
        "nbf": int(not_before),
        "exp": int(not_after),
        "revocation_required": bool(revocation_required),
        "policy_hash": policy_hash,
    }
    if tenant_id is not None:
        # V05: the tenant/security domain this authority is valid in. Signed
        # like every other claim. In MANDATE_TENANT_STRICT mode (the default)
        # an execution route only accepts a mandate whose tenant_id equals its
        # own trusted, server-side tenant -- see mandate_tenant_error().
        claims[TENANT_CLAIM] = tenant_id
    if extra:
        # Reserved fields cannot be overridden by extra claims.
        for key in extra:
            if key in claims or key in ("kid", "sig"):
                raise ValueError(f"extra mandate claim '{key}' is reserved")
        claims.update(extra)
    return signing_key.sign_token(claims)


# ---------------------------------------------------------------------------
# V05: mandate tenant binding
# ---------------------------------------------------------------------------

TENANT_CLAIM = "tenant_id"
#: Tenant isolation (the default): every mandate MUST carry a signed tenant_id
#: equal to the executing gateway's trusted, server-side tenant.
MANDATE_TENANT_STRICT = "strict"
#: Explicit legacy compatibility, server-side configuration only. A mandate
#: WITHOUT a tenant_id claim is accepted in any tenant, so this mode does NOT
#: provide tenant isolation for such mandates. A mandate that DOES carry the
#: claim is still enforced exactly as in strict mode (never ignored).
MANDATE_TENANT_LEGACY = "legacy-unscoped"
MANDATE_TENANT_MODES = (MANDATE_TENANT_STRICT, MANDATE_TENANT_LEGACY)


def mandate_tenant_error(mandate: Any, *, tenant_id: Any, mode: str) -> Optional[str]:
    """Return why ``mandate`` may not execute in the trusted tenant
    ``tenant_id``, or ``None`` if it may. Pure and total: never raises.

    Call it only on a mandate whose signature has already been verified, so
    the claim is issuer-asserted, not caller-asserted. ``tenant_id`` must be
    the gateway's server-side tenant (the authenticated mount), never a
    request field.
    """
    if mode not in MANDATE_TENANT_MODES:
        return f"MANDATE_TENANT_MODE_INVALID: {mode!r}; fail-closed"
    if not isinstance(tenant_id, str) or not tenant_id.strip():
        return "MISSING_TENANT_IDENTITY: no trusted server-side tenant; fail-closed"
    if not isinstance(mandate, dict) or TENANT_CLAIM not in mandate:
        if mode == MANDATE_TENANT_LEGACY:
            return None
        return ("MANDATE_TENANT_MISSING: mandate carries no signed tenant_id; "
                "tenant isolation requires one")
    claim = mandate[TENANT_CLAIM]
    if not isinstance(claim, str) or not claim.strip() or claim != claim.strip():
        return "MANDATE_TENANT_MALFORMED: tenant_id must be a non-empty string without surrounding whitespace"
    if claim != tenant_id:
        return "MANDATE_TENANT_MISMATCH: mandate not issued for this tenant"
    return None


@dataclass(frozen=True)
class MandateAuthorityDecision:
    verdict: Any  # Verdict
    reason: str
    constraints: Dict[str, Any] = field(default_factory=dict)
    mandate_id: Optional[str] = None
    forward_context: Dict[str, Any] = field(default_factory=dict)
    applied_changes: List[str] = field(default_factory=list)
    # PR #122 round 6, Finding 1: the verified mandate's own ``exp``,
    # carried forward from ``MandateResult.exp`` so a caller issuing a
    # decision token under this authority (ALLOW/CONSTRAIN only -- DENY
    # never issues a token) can clamp the token's exp to it. See
    # ``DecisionEngine.issue_token``'s ``max_exp`` parameter.
    mandate_exp: Optional[int] = None
    # R1 remediation: the verified approval binding (see
    # ``approval_binding_from_mandate``) when the authorizing mandate was
    # approval-minted. A caller that issues a token under this decision MUST
    # bind ``approval_binding["approval_id"]`` into the token so the
    # coordinator consumes the approval single-use at actuation.
    approval_binding: Optional[Dict[str, Any]] = None


class MandateAuthority:
    """Turns a *verified signed mandate* into an execution verdict, reusing the
    same constraint semantics as the config-driven AuthorityModel: within the
    mandate's bounds -> ALLOW; clampable breach -> CONSTRAIN (body rewritten);
    unclampable breach or failed verification -> DENY. Domain-neutral."""

    def __init__(self, verifier: "MandateVerifier") -> None:
        self.verifier = verifier

    async def authorize(
        self,
        mandate: Any,
        *,
        subject: str,
        action: str,
        resource: Optional[str],
        context: Dict[str, Any],
        now: Optional[int] = None,
        policy_hash: Optional[str] = None,
    ) -> MandateAuthorityDecision:
        from .authority import _constraint_violations, apply_constraints
        from .core import Verdict

        res = await self.verifier.verify(
            mandate, subject=subject, action=action, resource=resource,
            now=now, policy_hash=policy_hash,
        )
        if not res.ok:
            return MandateAuthorityDecision(Verdict.DENY, res.reason)

        violations = _constraint_violations(res.constraints, context)
        if not violations:
            final = dict(context)
            verdict, reason, changes = Verdict.ALLOW, f"verified mandate {res.mandate_id}", []
        else:
            constrained, changes = apply_constraints(res.constraints, context)
            if _constraint_violations(res.constraints, constrained):
                return MandateAuthorityDecision(
                    Verdict.DENY,
                    f"mandate {res.mandate_id} held but request cannot be constrained into compliance",
                    constraints=res.constraints, mandate_id=res.mandate_id,
                )
            final = constrained
            verdict = Verdict.CONSTRAIN
            reason = f"mandate {res.mandate_id} bounds applied: {'; '.join(changes)}"

        return MandateAuthorityDecision(
            verdict, reason, constraints=res.constraints, mandate_id=res.mandate_id,
            forward_context=final, applied_changes=changes, mandate_exp=res.exp,
            approval_binding=res.approval_binding,
        )


def mandate_budget(mandate: Mapping[str, Any], payload: Mapping[str, Any]):
    """(limit, descriptor) for the total one mandate may spend, or None when it
    does not bound an amount.

    ``max_amount`` bounds one operation. Unless the server configures its own
    cumulative limit for the action, it also bounds the sum over the mandate's
    lifetime: otherwise a 5000 mandate pays 18000 in four parts."""
    from .profiles import VelocityDescriptor
    from .velocity import VelocityLimit

    bound = (mandate.get("constraints") or {}).get("max_amount")
    amount = payload.get("amount")
    if bound is None or isinstance(amount, bool) or not isinstance(amount, (int, float)):
        return None
    mandate_id = mandate["mandate_id"]
    limit = VelocityLimit(
        name=f"mandate-budget:{mandate_id}",
        window_seconds=max(1, int(mandate["exp"]) - int(mandate["nbf"])),
        max_amount=float(bound), aggregate_by=("mandate",))
    return limit, VelocityDescriptor(dimensions={"mandate": mandate_id}, amount=float(amount))


class RevocationStatus(str, Enum):
    ACTIVE = "ACTIVE"            # confirmed not revoked
    REVOKED = "REVOKED"         # confirmed revoked
    UNAVAILABLE = "UNAVAILABLE"  # could not confirm -> fail closed


@dataclass(frozen=True)
class MandateResult:
    ok: bool
    reason: str
    mandate_id: Optional[str] = None
    subject: Optional[str] = None
    constraints: Dict[str, Any] = field(default_factory=dict)
    # PR #122 round 6, Finding 1: the verified mandate's own signed ``exp``
    # (absolute expiry), present whenever ``ok`` is True. Lets a caller that
    # goes on to issue a decision token under this mandate's authority
    # clamp the token's OWN exp so it can never carry MORE time-bounded
    # authority than the mandate that justified it -- see
    # ``MandateAuthorityDecision.mandate_exp`` and
    # ``DecisionEngine.issue_token``'s ``max_exp`` parameter.
    exp: Optional[int] = None
    # R1 remediation: the verified, signature-covered approval binding when
    # this mandate was minted by ``ApprovalService.approve()`` (see
    # ``approval_binding_from_mandate``). ``None`` for an ordinary standing
    # mandate. Never derived from anything but the signed mandate itself.
    approval_binding: Optional[Dict[str, Any]] = None


# --------------------------------------------------------------------------
# Approval-minted mandate binding (R1 remediation)
# --------------------------------------------------------------------------

# Signature-covered claims ``ApprovalService.approve()`` adds (via
# ``issue_mandate(extra=...)``). Their presence on a verified mandate is what
# makes it APPROVAL-DERIVED authority, independent of which route or API the
# caller chooses to present it on.
APPROVAL_BINDING_CLAIMS = ("approval_id", "single_use", "action_hash",
                           "payload_hash", "transaction_id")


class ApprovalBindingError(ValueError):
    """An approval-shaped mandate whose binding claims are incomplete or
    malformed. Always a denial (fail-closed), never "treat as ordinary"."""


def approval_binding_from_mandate(mandate: Mapping[str, Any]) -> Optional[Dict[str, Any]]:
    """Return the exact-operation binding of an approval-minted mandate, or
    ``None`` if the mandate carries NONE of the approval binding claims.

    R1 root cause: before this, the approval binding (approval_id ->
    single-use consume, payload/action/transaction binding, invalidation)
    was only enforced when the caller CHOSE ``execute_with_approval``; the
    same signed mandate presented on ``/mandates/execute`` was treated as a
    standing grant and every one of those checks was skipped. The binding is
    a property of the signed mandate, so it is derived here, from the
    signature-covered claims, and enforced on every route.

    Fail-closed: if ANY approval binding claim is present, ALL of them must
    be present and well-formed (and ``single_use`` must be ``True``) --
    otherwise :class:`ApprovalBindingError`. A partially-bound mandate is
    never downgraded to a standing one.
    """
    present = [k for k in APPROVAL_BINDING_CLAIMS if k in mandate]
    if not present:
        return None
    missing = [k for k in APPROVAL_BINDING_CLAIMS if k not in mandate]
    if missing:
        raise ApprovalBindingError(f"approval mandate missing binding claims {missing}")
    approval_id = mandate["approval_id"]
    if not isinstance(approval_id, str) or not approval_id.strip():
        raise ApprovalBindingError("approval_id must be a non-empty string")
    if mandate["single_use"] is not True:
        raise ApprovalBindingError("approval mandate must be single_use")
    for key in ("action_hash", "payload_hash"):
        value = mandate[key]
        # ``None`` is tolerated here ONLY so a legacy (pre-PR #121) record's
        # mandate is reported as the binding mismatch it is; ``None`` never
        # equals a computed hash, so it can never authorize anything.
        if value is not None and (not isinstance(value, str) or not value):
            raise ApprovalBindingError(f"{key} must be a non-empty string or null")
    tx = mandate["transaction_id"]
    if tx is not None and not isinstance(tx, str):
        raise ApprovalBindingError("transaction_id must be a string or null")
    return {
        "approval_id": approval_id,
        "action_hash": mandate["action_hash"],
        "payload_hash": mandate["payload_hash"],
        "transaction_id": tx,
        "single_use": True,
    }


def _scope_match(value: Optional[str], scope: List[str]) -> bool:
    import fnmatch
    if value is None:
        # A mandate that scopes a dimension requires that dimension to be named.
        return False
    return any(fnmatch.fnmatchcase(value, pat) for pat in scope)


class MandateVerifier:
    """Verifies a signed mandate against the operation it is meant to authorize.

    Order: signature & trusted issuer -> structural completeness -> validity
    window -> subject match -> action scope -> resource scope -> policy binding
    -> revocation. Any failure denies; any exception denies (fail-closed).
    """

    def __init__(
        self,
        *,
        trusted_keys: Dict[str, Ed25519PublicKey],
        revocation_registry: "Optional[RevocationRegistry]" = None,
        time_source: Optional[TrustedTimeSource] = None,
    ) -> None:
        self.trusted_keys = trusted_keys
        self.revocation_registry = revocation_registry
        # Clock-skew hardening (PR #122 round 3): default source of ``now``
        # when a caller does not supply one explicitly -- see
        # ``trusted_time.py``. Defaults to this process's own clock (the
        # pre-existing behavior) when not configured.
        self.time_source: TrustedTimeSource = time_source or LocalTimeSource()

    async def verify(
        self,
        mandate: Any,
        *,
        subject: str,
        action: str,
        resource: Optional[str],
        now: Optional[int] = None,
        policy_hash: Optional[str] = None,
    ) -> MandateResult:
        try:
            return await self._verify(
                mandate, subject=subject, action=action, resource=resource,
                now=now, policy_hash=policy_hash,
            )
        except Exception:
            return MandateResult(False, "MANDATE_ERROR: fail-closed")

    async def _verify(self, mandate, *, subject, action, resource, now, policy_hash) -> MandateResult:
        if not isinstance(mandate, dict) or not mandate:
            return MandateResult(False, "NO_MANDATE: no authority presented")

        public_key = self.trusted_keys.get(mandate.get("kid"))
        if public_key is None:
            return MandateResult(False, "UNTRUSTED_ISSUER: unknown or revoked issuer key")
        if not verify_token(mandate, public_key):
            return MandateResult(False, "INVALID_MANDATE_SIGNATURE: Ed25519 verification failed")

        for required in REQUIRED_FIELDS:
            if required not in mandate:
                return MandateResult(False, f"MALFORMED_MANDATE: missing {required}")

        # R3: a mandate signed before constraint validation existed (or by an
        # issuer that skipped it) must not authorize anything under bounds the
        # authority cannot enforce as written.
        from .authority import constraint_errors
        raw_constraints = mandate.get("constraints")
        bad_constraints = (constraint_errors(raw_constraints) if isinstance(raw_constraints, dict)
                           else [f"constraints must be an object, got {type(raw_constraints).__name__}"])
        if bad_constraints:
            return MandateResult(
                False, "MALFORMED_MANDATE_CONSTRAINTS: " + "; ".join(bad_constraints)
            )

        # R1: an approval-shaped mandate must carry a complete, well-formed
        # binding; a partial one is a denial, never a standing grant.
        try:
            approval_binding = approval_binding_from_mandate(mandate)
        except ApprovalBindingError as exc:
            return MandateResult(False, f"MALFORMED_APPROVAL_MANDATE: {exc}")

        if now is not None:
            ts = int(now)
        else:
            try:
                ts = await self.time_source.now()
            except TimeTrustError as exc:
                return MandateResult(False, f"{exc.reason}: {exc.detail}")
        nbf, exp = mandate.get("nbf"), mandate.get("exp")
        if not isinstance(nbf, int) or not isinstance(exp, int):
            return MandateResult(False, "MALFORMED_MANDATE: invalid validity window")
        if ts < nbf:
            return MandateResult(False, "MANDATE_NOT_YET_VALID")
        if ts >= exp:
            return MandateResult(False, "MANDATE_EXPIRED")

        if mandate.get("subject") != subject:
            return MandateResult(False, "SUBJECT_MISMATCH: mandate not issued to this subject")

        if not _scope_match(action, mandate.get("action_scope", [])):
            return MandateResult(False, "ACTION_SCOPE_MISMATCH: action outside mandate scope")

        # An empty scope grants no resource; "every resource" has to be written
        # as "*". Only an operation that names no resource needs no scope.
        resource_scope = mandate.get("resource_scope", [])
        if not resource_scope and resource is not None:
            return MandateResult(
                False, "RESOURCE_SCOPE_EMPTY: mandate names no resource; use \"*\" to grant all")
        if resource_scope and not _scope_match(resource, resource_scope):
            return MandateResult(False, "RESOURCE_SCOPE_MISMATCH: resource outside mandate scope")

        bound_policy = mandate.get("policy_hash")
        if policy_hash is not None and bound_policy is None:
            return MandateResult(
                False, "POLICY_BINDING_MISSING: mandate is not bound to a policy version")
        if policy_hash is not None and bound_policy != policy_hash:
            return MandateResult(False, "POLICY_BINDING_MISMATCH: mandate bound to another policy")

        if mandate.get("revocation_required"):
            if self.revocation_registry is None:
                return MandateResult(False, "REVOCATION_REQUIRED: no revocation service configured; fail-closed")
            status = await self.revocation_registry.check(mandate["mandate_id"])
            if status == RevocationStatus.REVOKED:
                return MandateResult(False, "MANDATE_REVOKED")
            if status != RevocationStatus.ACTIVE:
                return MandateResult(False, "REVOCATION_UNAVAILABLE: cannot confirm mandate active; fail-closed")

        return MandateResult(
            True, "MANDATE_VERIFIED",
            mandate_id=mandate["mandate_id"], subject=subject,
            constraints=dict(mandate.get("constraints", {})),
            exp=exp, approval_binding=approval_binding,
        )


# --------------------------------------------------------------------------
# Revocation registry
# --------------------------------------------------------------------------

class RevocationRegistry:
    """Interface marker. Implementations return RevocationStatus from ``check``."""


class InMemoryRevocationRegistry(RevocationRegistry):
    """Single-process revocation list (dev / tests)."""

    def __init__(self) -> None:
        self._revoked: set = set()

    async def revoke(self, mandate_id: str) -> bool:
        self._revoked.add(mandate_id)
        return True

    async def check(self, mandate_id: str) -> RevocationStatus:
        if not mandate_id or not isinstance(mandate_id, str):
            return RevocationStatus.UNAVAILABLE
        return RevocationStatus.REVOKED if mandate_id in self._revoked else RevocationStatus.ACTIVE


class RedisRevocationRegistry(RevocationRegistry):
    """Durable, multi-instance revocation list backed by a Redis set.

    Fail-closed: a Redis error/timeout yields ``UNAVAILABLE`` (the verifier
    treats that as a denial for revocation-required mandates), never a silent
    "assume active"."""

    def __init__(self, redis_client: Any, *, key: str = "mcc:revoked",
                 op_timeout_seconds: float = DEFAULT_OP_TIMEOUT_SECONDS) -> None:
        self._redis = redis_client
        self._key = key
        self._op_timeout = op_timeout_seconds

    @classmethod
    def from_url(cls, url: str, **kwargs: Any) -> "RedisRevocationRegistry":
        import redis.asyncio as redis
        op_timeout = kwargs.get("op_timeout_seconds", DEFAULT_OP_TIMEOUT_SECONDS)
        client = redis.from_url(
            url, socket_timeout=op_timeout,
            socket_connect_timeout=kwargs.pop("connect_timeout_seconds", 1.0),
            decode_responses=True,
        )
        return cls(client, **kwargs)

    async def revoke(self, mandate_id: str) -> bool:
        try:
            await asyncio.wait_for(self._redis.sadd(self._key, mandate_id), timeout=self._op_timeout)
            return True
        except Exception:
            return False

    async def check(self, mandate_id: str) -> RevocationStatus:
        if not mandate_id or not isinstance(mandate_id, str):
            return RevocationStatus.UNAVAILABLE
        try:
            is_member = await asyncio.wait_for(
                self._redis.sismember(self._key, mandate_id), timeout=self._op_timeout
            )
        except Exception:
            return RevocationStatus.UNAVAILABLE
        return RevocationStatus.REVOKED if is_member else RevocationStatus.ACTIVE


class RevocationConfigError(Exception):
    """Raised when the revocation backend is misconfigured (fail-closed start)."""


def revocation_registry_from_env(env: Optional[Mapping[str, str]] = None, *, name: str = "revoked"):
    """``MCC_REVOCATION_BACKEND`` = ``memory`` (default) or ``redis`` (requires
    ``MCC_REDIS_URL``). No silent fallback from redis to in-memory. ``name`` is
    the list: revoked mandates unless given.

    ``MCC_DEPLOYMENT_MODE=enforcement`` additionally refuses ``memory`` —
    explicit or default — with the same ``RevocationConfigError``, never a
    downgrade: a revoked-but-not-yet-expired mandate must not become valid
    again after a restart or on an instance that never observed the
    revocation. Mirrors the identical guard already applied to
    ``nonce_registry_from_env`` (``mcc_core.nonce``) for the same reason.
    """
    env = os.environ if env is None else env
    backend = env.get("MCC_REVOCATION_BACKEND", "memory").strip().lower()
    if backend in ("memory", "inmemory", "in-memory"):
        from .deployment_mode import is_enforcement_mode

        if is_enforcement_mode(env):
            raise RevocationConfigError(
                "MCC_DEPLOYMENT_MODE=enforcement refuses MCC_REVOCATION_BACKEND=memory "
                "(explicit or default); enforcement deployments require "
                "MCC_REVOCATION_BACKEND=redis with a usable MCC_REDIS_URL — no silent "
                "downgrade to volatile, non-durable, non-shared revocation state"
            )
        return InMemoryRevocationRegistry()
    if backend == "redis":
        from . import redis_keys
        from .redis_client import RedisConfigError, redis_client_from_env

        try:
            client = redis_client_from_env(env)
        except RedisConfigError as exc:
            raise RevocationConfigError(
                "MCC_REVOCATION_BACKEND=redis requires MCC_REDIS_URL; refusing to "
                f"fall back to in-memory revocation ({exc})"
            )
        return RedisRevocationRegistry(client, key=redis_keys.singleton_key(name, env))
    raise RevocationConfigError(
        f"unknown MCC_REVOCATION_BACKEND={backend!r}; expected 'memory' or 'redis'"
    )
