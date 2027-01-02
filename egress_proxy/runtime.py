"""Wire the embedded unified runtime for the egress proxy (no parallel engine).

The proxy embeds the *same* runtime the gateway uses, via the canonical
in-process governed client ``GovernedMCCClient`` (AuthorityModel + DecisionEngine
+ ConsensusVerifier + ChallengeService + EnforcementCoordinator + ExecutionGate +
ApprovalService + nonce/idempotency/velocity/approval/challenge registries). The
proxy supplies only:

* the **egress authority policy** (which is just an ``AuthorityModel`` config
  plus lists of permitted query parameters, paths and body fields —
  ``http.request`` requires the ``http.egress`` mandate; ALLOW within bounds,
  CONSTRAIN on a clampable breach, ESCALATE without a mandate, DENY otherwise);
* the **governed executor** (the outbound HTTP call);
* the **destination policy** (SSRF).

Every ALLOW/DENY/ESCALATE/CONSTRAIN verdict and every enforcement step comes from
that runtime — the proxy decides nothing.
"""

from __future__ import annotations

import json
import re
import time
from pathlib import Path
from typing import Any, Dict, List, Mapping, Optional

from mcc_core import (
    ActionPolicy,
    AuthorityDecision,
    AuthorityModel,
    Mandate,
    MandateRegistry,
    SigningKey,
    Verdict,
    approval_registry_from_env,
    challenge_registry_from_env,
    idempotency_registry_from_env,
    nonce_registry_from_env,
    velocity_registry_from_env,
)

from mcc_core.deployment_mode import (
    is_enforcement_mode,
    refuse_development_settings,
    service_key_problems,
)

from mcc_core.governed_client import DEMO_TENANT_ID, GovernedMCCClient, OperatorConsole

from .config import EgressSettings
from .executor import HTTPEgressExecutor
from .refusal_limit import RefusalLimiter
from .ssrf import DestinationPolicy, Resolver


# One path segment a ``*`` may stand for. No percent-encoding, no ``;``, and
# never ``.`` / ``..``: servers disagree on how to decode and normalize those.
_SEGMENT = re.compile(r"(?!\.{1,2}$)[A-Za-z0-9._~@:+,=-]+")


def _validate_path_pattern(pattern: str) -> List[str]:
    """``/a/b`` or ``/a/*/b``; ``*`` stands for exactly one whole segment."""
    segments = pattern.split("/")
    if (not pattern.startswith("/") or any(c in pattern for c in "?#\\")
            or any(s in (".", "..") or ("*" in s and s != "*") for s in segments)):
        raise ValueError(f"MCC_EGRESS_ALLOWED_PATHS: unsupported path pattern {pattern!r}")
    return segments


class EgressAuthorityModel(AuthorityModel):
    """``AuthorityModel`` plus the egress rules the constraint convention
    cannot express: which query parameter names, URL paths and top-level JSON
    body fields a request may carry.

    A bound such as ``max_body.amount`` says nothing about a second ``amount``
    in the query string, a field ``total`` next to it, or another endpoint on
    the same host. Anything not listed is ``DENY`` for every identity, with or
    without a mandate, so it never reaches an operator as an ESCALATE. These
    are deployment rules, like the host list.
    """

    def __init__(self, *, allowed_query_params: List[str],
                 allowed_paths: Optional[List[str]] = None,
                 allowed_body_fields: Optional[List[str]] = None, **kwargs: Any) -> None:
        super().__init__(**kwargs)
        self.allowed_query_params = frozenset(allowed_query_params)
        self.allowed_paths = (None if allowed_paths is None
                              else [_validate_path_pattern(p) for p in allowed_paths])
        self.allowed_body_fields = (None if allowed_body_fields is None
                                    else frozenset(allowed_body_fields))

    def _query_allowed(self, query: Any) -> bool:
        if query is None:
            return True
        # Anything but the canonical list of [name, value] pairs is refused.
        return isinstance(query, (list, tuple)) and all(
            isinstance(pair, (list, tuple)) and len(pair) == 2
            and isinstance(pair[0], str) and pair[0] in self.allowed_query_params
            for pair in query)

    def _path_allowed(self, path: Any) -> bool:
        if self.allowed_paths is None:
            return True
        if not isinstance(path, str):
            return False
        segments = path.split("/")
        return any(
            len(pattern) == len(segments) and all(
                _SEGMENT.fullmatch(got) is not None if want == "*" else got == want
                for want, got in zip(pattern, segments))
            for pattern in self.allowed_paths)

    def _body_allowed(self, context: Mapping[str, Any]) -> bool:
        if self.allowed_body_fields is None:
            return True
        kind = context.get("body_kind")
        if kind == "empty":
            return True
        # A body that is not a JSON object has no field names to check.
        return kind == "json" and all(
            key[len("body."):] in self.allowed_body_fields
            for key in context if isinstance(key, str) and key.startswith("body."))

    def evaluate(self, *, identity: str, action: str,
                 context: Optional[Dict[str, Any]] = None,
                 now: Optional[int] = None) -> AuthorityDecision:
        ctx = context or {}
        # The refused names are caller-controlled text: left out of the reason.
        reason = None
        if not self._path_allowed(ctx.get("path")):
            reason = "PATH_NOT_ALLOWED: the URL path is not listed in MCC_EGRESS_ALLOWED_PATHS"
        elif not self._query_allowed(ctx.get("query")):
            reason = ("QUERY_NOT_ALLOWED: the request carries a query parameter that is not "
                      "listed in MCC_EGRESS_ALLOWED_QUERY_PARAMS")
        elif not self._body_allowed(ctx):
            reason = ("BODY_NOT_ALLOWED: the request body carries a field that is not listed in "
                      "MCC_EGRESS_ALLOWED_BODY_FIELDS, or is not a JSON object")
        if reason is not None:
            return AuthorityDecision(
                verdict=Verdict.DENY, reason=reason, constraints={}, matched_action=action,
                authority_required="http.egress", mandate_holder=None)
        return super().evaluate(identity=identity, action=action, context=context, now=now)


def build_egress_authority(settings: EgressSettings) -> AuthorityModel:
    """The egress policy as an ``AuthorityModel`` (the existing decision engine).

    Constraints are evaluated by the existing convention against the canonical
    action's flat fields: ``allowed_host``/``allowed_method`` on the envelope,
    ``max_body.amount`` on a JSON body field (a CONSTRAIN clamp rewrites it → a
    new action hash)."""
    # allowed_host is always present: an empty allow-list denies every host
    # (deny-by-default — no implicit permissive destination default).
    constraints: Dict[str, Any] = {
        "allowed_method": settings.allowed_methods_list(),
        "allowed_host": settings.allowed_hosts_list(),
    }
    if settings.max_amount is not None:
        constraints["max_body.amount"] = settings.max_amount
    registry = MandateRegistry([
        Mandate(holder=settings.egress_actor_mandate, authority="http.egress",
                constraints=constraints),
    ])
    policies = [
        ActionPolicy(action="http.request", requires="http.egress",
                     on_mandate=Verdict.ALLOW, on_violation=Verdict.CONSTRAIN,
                     without_mandate=Verdict.ESCALATE),
    ]
    return EgressAuthorityModel(
        allowed_query_params=settings.allowed_query_params_list(),
        allowed_paths=settings.allowed_paths_list(),
        allowed_body_fields=settings.allowed_body_fields_list(),
        registry=registry, policies=policies, default=Verdict.DENY)


def build_destination_policy(settings: EgressSettings) -> DestinationPolicy:
    hosts = settings.allowed_hosts_list()
    return DestinationPolicy(
        allow_loopback=settings.allow_loopback,
        allow_private=settings.allow_private,
        allow_link_local=settings.allow_link_local,
        allowed_hosts=frozenset(hosts) if hosts else None,
    )


def build_executor(settings: EgressSettings, *, resolver: Optional[Resolver] = None) -> HTTPEgressExecutor:
    import ssl

    tls_min = ssl.TLSVersion.TLSv1_3 if settings.tls_min_version.strip() == "1.3" \
        else ssl.TLSVersion.TLSv1_2
    return HTTPEgressExecutor(
        policy=build_destination_policy(settings),
        connect_timeout=settings.connect_timeout_seconds,
        read_timeout=settings.read_timeout_seconds,
        total_timeout=settings.total_timeout_seconds,
        max_response_bytes=settings.max_response_bytes,
        resolver=resolver,
        require_https=settings.require_https,
        allow_http=settings.allow_http,
        tls_ca_file=settings.tls_ca_file or None,
        tls_min_version=tls_min,
        max_redirects=settings.max_redirects,
    )


def _load_trusted_evaluators(path: str) -> Dict[str, Any]:
    from gateway.trust import load_trust_config

    trust = load_trust_config(json.loads(Path(path).read_text(encoding="utf-8")))
    return trust.active_trusted_keys(now=int(time.time()))


def _build_credential_provider(settings: EgressSettings):
    """Build the credential provider from a secret-free config (fail-closed: a
    selected provider with a missing/invalid config refuses startup)."""
    from .credentials import build_provider_from_config

    provider = (settings.credential_provider or "none").strip().lower()
    if provider in ("", "none"):
        return None
    if not settings.credential_config:
        raise RuntimeError(
            f"MCC_EGRESS_CREDENTIAL_PROVIDER={provider} requires MCC_EGRESS_CREDENTIAL_CONFIG; "
            "refusing fail-open startup")
    config = json.loads(Path(settings.credential_config).read_text(encoding="utf-8"))
    return build_provider_from_config(provider, config)


def enforcement_problems(settings: EgressSettings) -> List[str]:
    """Development-grade settings an enforcement egress proxy must not run with."""
    problems = service_key_problems(
        api_key_name="MCC_EGRESS_API_KEY", api_key=settings.api_key,
        operator_key_name="MCC_EGRESS_OPERATOR_API_KEY", operator_key=settings.operator_api_key)
    if not settings.signing_key_path.strip():
        problems.append("MCC_EGRESS_SIGNING_KEY_PATH is not set (ephemeral signing key)")
    if settings.allow_http or not settings.require_https:
        problems.append("plain HTTP is allowed (MCC_EGRESS_ALLOW_HTTP / MCC_EGRESS_REQUIRE_HTTPS)")
    if settings.allowed_paths is None:
        problems.append("MCC_EGRESS_ALLOWED_PATHS is not set (every path on an allowed host)")
    if settings.allowed_body_fields is None:
        problems.append("MCC_EGRESS_ALLOWED_BODY_FIELDS is not set (every JSON body field)")
    if settings.max_refusals == 0:
        problems.append("MCC_EGRESS_MAX_REFUSALS is 0 (an agent may probe the policy without limit)")
    if settings.allow_loopback:
        problems.append("MCC_EGRESS_ALLOW_LOOPBACK is on (test-only)")
    if settings.tenant_id == DEMO_TENANT_ID:
        problems.append(f"MCC_EGRESS_TENANT_ID is the demo tenant {DEMO_TENANT_ID!r}")
    return problems


class EgressRuntime:
    """The embedded runtime + the egress-specific executor and policy."""

    def __init__(self, settings: EgressSettings, *, env: Optional[Mapping[str, str]] = None,
                 resolver: Optional[Resolver] = None) -> None:
        import os

        self.settings = settings
        env = os.environ if env is None else env
        if is_enforcement_mode(env):
            refuse_development_settings(enforcement_problems(settings))
        self.executor = build_executor(settings, resolver=resolver)

        signing_key = (SigningKey.from_pem_file(settings.signing_key_path, settings.signing_key_id)
                       if settings.signing_key_path else None)
        self.ephemeral_signing_key = signing_key is None

        trusted_evaluators: Dict[str, Any] = {}
        if settings.require_consensus:
            if not settings.consensus_trust_config:
                raise RuntimeError(
                    "MCC_EGRESS_REQUIRE_CONSENSUS set but no consensus trust config; "
                    "refusing fail-open startup")
            trusted_evaluators = _load_trusted_evaluators(settings.consensus_trust_config)

        # Independent authority-side policy for unattended ESCALATE
        # auto-approval (PROPOSAL != PERMISSION): None unless
        # MCC_EGRESS_AUTHORITY_POLICY_CONFIG is set. Fails closed at startup
        # (raises) if set but the file is missing/malformed.
        from mcc_core import (
            approval_max_ttl_from_env,
            approval_request_limit_from_env,
            approval_require_review_from_env,
            authority_policy_from_env,
        )

        authority_policy = authority_policy_from_env(
            env, var_name="MCC_EGRESS_AUTHORITY_POLICY_CONFIG")

        velocity_registry = velocity_registry_from_env(env)
        self.refusal_limiter = RefusalLimiter(
            velocity_registry, tenant_id=settings.tenant_id,
            max_refusals=settings.max_refusals,
            window_seconds=settings.refusal_window_seconds) if settings.max_refusals else None

        # Registries from the environment (Redis with no silent fallback; missing
        # required Redis refuses startup inside these builders).
        # The trusted clock of this proxy (MCC_TIME_TRUST_BACKEND), used by
        # every time check below. Before 2027-01-01 the proxy ignored the
        # setting and always used its own clock. Enforcement refuses "local".
        from mcc_core.trusted_time import trusted_time_source_from_env
        self.time_source = trusted_time_source_from_env(env)
        self.client = GovernedMCCClient(
            executor=self.executor,
            time_source=self.time_source,
            authority=build_egress_authority(settings),
            signing_key=signing_key,
            policy_hash=_policy_hash(settings),
            audience=settings.audience,
            audit_path=settings.audit_log_path,
            nonce_registry=nonce_registry_from_env(env),
            idempotency_registry=idempotency_registry_from_env(env),
            velocity_registry=velocity_registry,
            approval_registry=approval_registry_from_env(env),
            challenge_registry=challenge_registry_from_env(env),
            consensus_required=settings.require_consensus,
            consensus_threshold=settings.consensus_threshold,
            trusted_evaluators=trusted_evaluators,
            authority_policy=authority_policy,
            tenant_id=settings.tenant_id,
            decision_audit_details=_decision_audit_details,
            # Consensus evidence is bound to this proxy's tenant: votes must
            # carry tenant_id, challenges are issued to (tenant, actor).
            bind_tenant=True,
            approval_max_ttl_seconds=approval_max_ttl_from_env(env),
            approval_request_limit=approval_request_limit_from_env(env),
            approval_require_review=approval_require_review_from_env(
                env, has_authority_policy=authority_policy is not None),
        )
        # The operator-approve/deny capability is a SEPARATE object from
        # ``self.client`` (the proposer-facing surface: evaluate/request_approval/
        # execute). Both share the same underlying ApprovalService -- this
        # process is the trusted gateway boundary and legitimately holds
        # the full authority -- but no caller holding only ``self.client``
        # has an approve()/deny_approval() method to call; only
        # ``self.operator`` does, reached exclusively via app.py's
        # ``require_operator``-gated endpoints.
        self.operator = OperatorConsole(self.client)
        # Audit-chain integrity: verified at startup and periodically; while it
        # is not HEALTHY nothing is issued (client) or sent (coordinator).
        # Mandatory in enforcement mode, opt-in elsewhere
        # (MCC_REQUIRE_AUDIT_INTEGRITY). The periodic pass is started on the
        # app's event loop (see app.py).
        from mcc_core.audit_integrity import required_integrity_monitor
        self.integrity_monitor = required_integrity_monitor(
            env, self.client.audit, service="egress proxy", log_name="egress",
            time_source=self.time_source)
        if self.integrity_monitor is not None:
            self.client.set_integrity_monitor(self.integrity_monitor)
        # Share the runtime's audit chain so the executor can append safe egress
        # execution metadata to the SAME hash chain (post-actuation; the durable
        # pre-actuation record remains the coordinator's responsibility).
        self.executor.audit = self.client.audit
        # Credential references: build the provider (fail-closed startup if a
        # provider is selected but misconfigured) and bind the environment scope.
        self.executor.credential_provider = _build_credential_provider(settings)
        self.executor.env_name = settings.mcc_env
        # Operational logger (structured, redacted events; never the audit chain).
        import logging
        self.logger = logging.getLogger("mcc.egress")

    @property
    def policy_hash(self) -> str:
        return self.client.policy_hash

    def record_refused_request(self, *, actor: str, resource: Optional[str], method: str,
                               host: Optional[str], transaction_id: Optional[str],
                               correlation_id: str, error_code: str) -> None:
        """Audit a request refused before any policy decision (malformed, a
        destination the SSRF policy rejects, or the refusal limit). The refusal
        stands either way."""
        try:
            self.client.audit.append({
                **_destination_fields(host, method), "kind": "egress_request_refused",
                "error_code": error_code, "actor_id": actor, "resource_id": resource,
                "transaction_id": transaction_id, "correlation_id": correlation_id,
                "tenant_id": self.settings.tenant_id, "policy_hash": self.policy_hash})
        except Exception:  # noqa: BLE001
            self.logger.error("audit write failed for a refused request | correlation_id=%s",
                              correlation_id)


def _destination_fields(host: Any, method: Any) -> Dict[str, Any]:
    """Where a refused request was going. Not the path, query or body: they
    may carry personal data and the chain is append-only. ``payload_hash``
    binds them. Both values are caller-controlled, so they are bounded."""
    return {"host": str(host or "")[:255], "method": str(method or "").upper()[:16]}


def _decision_audit_details(proposed: Any, reason: str) -> Dict[str, Any]:
    from .observability import classify_reason

    return {**_destination_fields(proposed.payload.get("host"), proposed.payload.get("method")),
            "port": proposed.payload.get("port"), "error_code": classify_reason(reason).value}


def _sorted_or_none(names: Optional[List[str]]) -> Optional[List[str]]:
    return None if names is None else sorted(names)


def _policy_hash(settings: EgressSettings) -> str:
    from mcc_core import canonical_bytes, sha256_hex

    return sha256_hex(canonical_bytes({
        "policy_id": settings.policy_id,
        "actor": settings.egress_actor_mandate,
        "allowed_hosts": settings.allowed_hosts_list(),
        "allowed_methods": settings.allowed_methods_list(),
        "allowed_query_params": sorted(settings.allowed_query_params_list()),
        "allowed_paths": _sorted_or_none(settings.allowed_paths_list()),
        "allowed_body_fields": _sorted_or_none(settings.allowed_body_fields_list()),
        "max_amount": settings.max_amount,
    }))
