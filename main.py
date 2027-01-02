#!/usr/bin/env python3
"""
MCC-Core — Execution Governance Runtime with OPA/Rego Policy Adapter

Reference implementation:
- Real OPA/Rego policy evaluation via /v1/data/mcc/decision
- Fail-closed behavior when OPA is unavailable or returns invalid output
- Explicit outcomes: ALLOW / DENY / ESCALATE / CONSTRAIN
- Ed25519-signed decision tokens for ALLOW and CONSTRAIN only
- Append-only hash-chain audit log (fsync on every write)
- Idempotency cache
- Prometheus metrics
- Optional Redis connection placeholder

Intent is not authority.
Execution requires a verified decision.
No verified decision — no execution.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import logging
import math
import os
import sys
import time
import uuid
from pathlib import Path
from enum import Enum
from dataclasses import dataclass
from typing import Any, Dict, List, Mapping, Optional

import httpx
import redis.asyncio as redis
from fastapi import Depends, FastAPI, Header, HTTPException, Request, Response
from fastapi.middleware.cors import CORSMiddleware
from prometheus_client import Counter, Histogram, generate_latest
from pydantic import BaseModel, Field
from pydantic_settings import BaseSettings, SettingsConfigDict

sys.path.insert(0, str(Path(__file__).resolve().parent / "src"))

from mcc_core import (
    ActuationStatus,
    AuditLog,
    ChallengeService,
    ConsensusPolicy,
    ConsensusVerifier,
    DecisionEngine,
    EnforcementCoordinator,
    ExecutionGate,
    InMemoryChallengeRegistry,
    InMemoryIdempotencyRegistry,
    InMemoryNonceRegistry,
    InMemoryVelocityRegistry,
    PolicyBundle,
    PolicyBundleError,
    ProfileRegistry,
    RUNTIME_VERSION,
    RedisChallengeRegistry,
    RedisConfigError,
    RedisIdempotencyRegistry,
    RedisNonceRegistry,
    RedisVelocityRegistry,
    SigningKey,
    hash_payload,
    public_key_from_b64,
    redis_client_from_env,
)
from mcc_core import redis_keys
from mcc_core.client_tls import httpx_client_context
from mcc_core.audit_integrity import integrity_refusal, required_integrity_monitor
from mcc_core.trusted_time import trusted_time_source_from_env
from mcc_core.deployment_mode import (
    is_enforcement_mode,
    refuse_development_settings,
    service_key_problems,
)


# ---------- Settings ----------

class Settings(BaseSettings):
    redis_url: str = "redis://redis:6379"

    signing_key_path: str = ""
    signing_key_id: str = "mcc-core-dev-key-1"
    # Development only: sign with a key generated at startup. Its tokens cannot
    # be verified after a restart, nor by any gate that did not learn the key.
    allow_ephemeral_signing_key: bool = False
    token_issuer: str = "mcc/core"
    token_audience: str = "execution-gate-1"
    token_ttl_seconds: int = 60

    audit_log_path: str = "audit.jsonl"
    policy_bundle_path: str = "policies/mcc.rego"
    policy_id: str = "mcc.rego/v1"
    # "sha256:..." of the approved policy file. Another file refuses startup.
    policy_expected_hash: str = ""

    api_key: str = "demo-key"

    use_opa: bool = True
    opa_url: str = "http://opa:8181"
    opa_data_path: str = "mcc/decision"
    opa_timeout_seconds: float = 1.5

    # --- Multi-Context Consensus + gateway challenge (governance layer) ---
    # Path to the evaluator trust config (same JSON shape as the gateway trust
    # set: issuers -> keys -> {kid, public_key_b64}). When set AND a policy
    # bundle is loaded, the full governance pipeline is ACTIVE on /evaluate:
    # challenge issuance -> policy decision -> N-of-M quorum -> ExecutionGate
    # (+ nonce consume) -> challenge consume -> hash-chain audit. Unset = the
    # base policy-decision runtime (governance reported as disabled in /health).
    consensus_trust_config: str = ""
    consensus_threshold: int = 3
    challenge_ttl_seconds: int = 120
    # Shared governance state backend for the wired /evaluate pipeline:
    #   "memory" (default) -> process-local in-memory registries (single
    #                         instance only; replay/idempotency/velocity are NOT
    #                         shared across processes).
    #   "redis"            -> Redis-backed shared registries (multi-instance
    #                         enforcement). Requires MCC_REDIS_URL; refuses to
    #                         fall back to memory (fail-closed startup).
    governance_backend: str = "memory"
    # When true, refuse to start without a usable governance configuration —
    # no fail-open: a deployment that asked for governance must not silently
    # run in base mode.
    require_governance: bool = False

    model_config = SettingsConfigDict(env_prefix="MCC_")


settings = Settings()


def enforcement_problems(cfg: Settings) -> List[str]:
    """Development-grade settings an enforcement runtime must not run with."""
    problems = service_key_problems(api_key_name="MCC_API_KEY", api_key=cfg.api_key)
    if not cfg.signing_key_path.strip():
        problems.append("MCC_SIGNING_KEY_PATH is not set (ephemeral signing key)")
    if not cfg.policy_expected_hash.strip():
        problems.append("MCC_POLICY_EXPECTED_HASH is not set (any policy file is accepted)")
    if not cfg.use_opa:
        problems.append("MCC_USE_OPA=false selects the non-production local fallback policy")
    if cfg.consensus_trust_config.strip() and cfg.governance_backend.strip().lower() != "redis":
        problems.append("MCC_GOVERNANCE_BACKEND is not 'redis' (process-local replay state)")
    return problems


# Evaluated once at startup, before any key is generated. An unrecognized
# MCC_DEPLOYMENT_MODE raises here too.
if is_enforcement_mode():
    refuse_development_settings(enforcement_problems(settings))


# Canonical runtime release version comes from mcc_core.version (single source
# of truth: the repo-root VERSION file). Imported above as RUNTIME_VERSION.


# ---------- Logging ----------

logging.basicConfig(level="INFO")
logger = logging.getLogger("mcc")


# ---------- Metrics ----------

DECISIONS = Counter("mcc_decisions_total", "MCC decisions", ["decision"])
OPA_ERRORS = Counter("mcc_opa_errors_total", "OPA evaluation errors", ["reason"])
LATENCY = Histogram("mcc_latency_seconds", "MCC evaluation latency")

# Governance-layer metrics (Phase 1 wiring).
QUORUM = Counter("mcc_quorum_total", "N-of-M quorum verification outcomes", ["result"])
CHALLENGE = Counter("mcc_challenge_total", "Consensus challenge outcomes", ["result"])
NONCE_REPLAY = Counter("mcc_nonce_replay_total", "Replayed / unusable nonce at the gate")
EVALUATOR_REJECTED = Counter(
    "mcc_evaluator_rejected_total", "Evaluator votes rejected during quorum", ["reason"]
)


# ---------- Redis ----------

redis_client: Optional[redis.Redis] = None


async def get_redis() -> redis.Redis:
    global redis_client
    if redis_client is None:
        redis_client = redis.from_url(settings.redis_url, decode_responses=True)
    return redis_client


# ---------- Models ----------

class Decision(str, Enum):
    ALLOW = "ALLOW"
    DENY = "DENY"
    ESCALATE = "ESCALATE"
    CONSTRAIN = "CONSTRAIN"


class EvaluateRequest(BaseModel):
    session_id: str = Field(..., min_length=1)
    intent: str = Field(..., min_length=1)
    args: Dict[str, Any] = Field(default_factory=dict)
    idempotency_key: Optional[str] = None
    # --- governance (Phase B) ---
    resource: Optional[str] = None
    # The challenge issued by POST /evaluate/challenge for this exact operation.
    challenge_id: Optional[str] = None
    # Cryptographically signed evaluator votes (each a signed token), bound to
    # the challenge nonce. Quorum is N-of-M over DISTINCT TRUSTED evaluator
    # identities. (Verified votes are NOT a guarantee of evaluator independence.)
    votes: Optional[List[Dict[str, Any]]] = None


class EvaluateResponse(BaseModel):
    decision: Decision
    trace_id: str
    reason: str
    constraints: Dict[str, Any] = Field(default_factory=dict)
    policy_engine: str = "opa"
    policy_ref: Optional[str] = None
    decision_token: Optional[Dict[str, Any]] = None
    # Governance evidence echoed back when the full pipeline ran.
    quorum: Optional[Dict[str, Any]] = None


class ChallengeRequest(BaseModel):
    session_id: str = Field(..., min_length=1)
    intent: str = Field(..., min_length=1)
    args: Dict[str, Any] = Field(default_factory=dict)
    resource: Optional[str] = None


class ChallengeResponse(BaseModel):
    challenge_id: str
    nonce: str
    action: str
    actor: str
    resource: Optional[str] = None
    payload_hash: str
    policy_hash: Optional[str] = None
    # The tenant and principal the challenge was issued to. Each evaluator vote
    # must carry this tenant_id; evidence for another tenant is refused.
    tenant_id: Optional[str] = None
    principal_id: Optional[str] = None
    issued_at: int
    expires_at: int


class PolicyDecision(BaseModel):
    decision: Decision
    reason: str
    constraints: Dict[str, Any] = Field(default_factory=dict)
    policy_ref: Optional[str] = None


# ---------- Auth ----------

# F1b: per-principal identity. The tenant AND the principal come from the
# presented credential (MCC_AGENT_CREDENTIALS_CONFIG, SHA-256 hashes only),
# never from session_id/body. In strict mode (MCC_AGENT_IDENTITY_MODE, the
# default) the single MCC_API_KEY is refused (403 AGENT_IDENTITY_REQUIRED):
# a shared tenant key cannot choose whose decision token is minted. Without
# a registry, strict mode serves no decisions at all (fail closed). Before
# F1b any MCC_API_KEY holder chose the token subject via session_id and
# could read another caller's cached response by reusing its
# idempotency_key (reproduced on 0315574).
from mcc_core.agent_identity import (  # noqa: E402
    AGENT_IDENTITY_LEGACY,
    agent_identity_mode_from_env,
    agent_registry_from_env,
)
from mcc_core.agent_signature import install_agent_auth, resolve_caller  # noqa: E402

IDENTITY_MODE = agent_identity_mode_from_env(os.environ)
AGENT_CREDENTIALS = agent_registry_from_env(os.environ)   # malformed file -> refuse to start
if AGENT_CREDENTIALS is not None and AGENT_CREDENTIALS.principals_in_multiple_tenants():
    # The governance pipeline binds challenges and votes to the actor (the
    # authenticated principal), not to the tenant; a principal id shared by
    # two tenants would make that binding ambiguous. Refuse (fail closed).
    raise RuntimeError("MCC_AGENT_CREDENTIALS_CONFIG registers a principal in more than one "
                       "tenant; principal ids must be unique for main.py")


def get_tenant(request: Request, x_api_key: Optional[str] = Header(default=None)) -> Dict[str, Optional[str]]:
    """``{"tenant", "principal"}`` of the authenticated caller. ``principal``
    is ``None`` only for the shared key in explicit legacy mode."""
    if AGENT_CREDENTIALS is not None:
        res = resolve_caller(AGENT_CREDENTIALS, request.scope, x_api_key)
        if res.agent is not None:
            return {"tenant": res.agent.tenant_id, "principal": res.agent.principal_id}
        if res.error == "AGENT_CREDENTIAL_REVOKED":
            raise HTTPException(status_code=403, detail=res.error)
    if x_api_key is not None and x_api_key == settings.api_key:
        if IDENTITY_MODE == AGENT_IDENTITY_LEGACY:
            return {"tenant": "demo", "principal": None}
        raise HTTPException(status_code=403, detail=(
            "AGENT_IDENTITY_REQUIRED: the shared tenant key cannot obtain decisions; "
            "authenticate as an individually registered principal"))
    raise HTTPException(status_code=401, detail="INVALID_API_KEY")


def _actor_for(tenant_ctx: Dict[str, Optional[str]], session_id: str) -> str:
    """F1b: the token subject/actor IS the authenticated principal. The
    caller's session_id must name that same principal (``agent/<session_id>``)
    -- it is never proof of identity. Refused (403) before any policy
    evaluation, audit record, challenge or token. Legacy shared key only:
    the pre-F1b caller-asserted ``agent/<session_id>``."""
    claimed = f"agent/{session_id}"
    principal = tenant_ctx.get("principal")
    if principal is None:
        if IDENTITY_MODE == AGENT_IDENTITY_LEGACY:
            return claimed
        raise HTTPException(status_code=403, detail="AGENT_IDENTITY_REQUIRED; fail-closed")
    if claimed != principal:
        raise HTTPException(status_code=403, detail=(
            "AGENT_PRINCIPAL_MISMATCH: session_id does not name the authenticated principal"))
    return principal


# ---------- OPA Adapter ----------

class OPAAdapter:
    """
    Real OPA/Rego adapter.

    Calls:
        POST {OPA_URL}/v1/data/{OPA_DATA_PATH}

    Expected OPA response:
        {
          "result": {
            "decision": "ALLOW|DENY|ESCALATE|CONSTRAIN",
            "reason": "...",
            "constraints": {...},
            "policy_ref": "optional"
          }
        }

    Fail-closed rule:
        Any timeout, connection error, invalid JSON, missing result,
        or invalid decision resolves to DENY.
    """

    def __init__(self, base_url: str, data_path: str, timeout_seconds: float) -> None:
        self.base_url = base_url.rstrip("/")
        self.data_path = data_path.strip("/")
        self.timeout_seconds = timeout_seconds

    async def evaluate(
        self,
        *,
        tenant: str,
        trace_id: str,
        req: EvaluateRequest,
    ) -> PolicyDecision:
        url = f"{self.base_url}/v1/data/{self.data_path}"
        payload = {
            "input": {
                "tenant": tenant,
                "trace_id": trace_id,
                "session_id": req.session_id,
                "intent": req.intent,
                "args": req.args,
                "ts_unix": int(time.time()),
            }
        }

        try:
            async with httpx.AsyncClient(timeout=self.timeout_seconds,
                                         verify=httpx_client_context()) as client:
                response = await client.post(url, json=payload)
                response.raise_for_status()
                data = response.json()
        except httpx.TimeoutException:
            OPA_ERRORS.labels(reason="timeout").inc()
            logger.warning("OPA timeout; fail closed | trace=%s", trace_id)
            return self._deny("OPA timeout; fail closed")
        except httpx.HTTPError as exc:
            OPA_ERRORS.labels(reason="http_error").inc()
            logger.warning("OPA HTTP error; fail closed | trace=%s | error=%s", trace_id, exc)
            return self._deny("OPA HTTP error; fail closed")
        except json.JSONDecodeError:
            OPA_ERRORS.labels(reason="invalid_json").inc()
            logger.warning("OPA invalid JSON; fail closed | trace=%s", trace_id)
            return self._deny("OPA invalid JSON; fail closed")
        except (TypeError, ValueError):
            # R2: an input OPA cannot even receive (e.g. NaN/Infinity anywhere
            # in ``args`` is not JSON-serializable) used to escape as an
            # unhandled 500. It is a denial, never an error path.
            OPA_ERRORS.labels(reason="unserializable_input").inc()
            logger.warning("OPA input not serializable; fail closed | trace=%s", trace_id)
            return self._deny("OPA input not serializable; fail closed")

        result = data.get("result")
        if not isinstance(result, dict):
            OPA_ERRORS.labels(reason="missing_result").inc()
            logger.warning("OPA missing result; fail closed | trace=%s", trace_id)
            return self._deny("OPA missing result; fail closed")

        try:
            return PolicyDecision(
                decision=Decision(result.get("decision")),
                reason=str(result.get("reason") or "OPA decision"),
                constraints=result.get("constraints") if isinstance(result.get("constraints"), dict) else {},
                policy_ref=result.get("policy_ref"),
            )
        except Exception:
            OPA_ERRORS.labels(reason="invalid_decision").inc()
            logger.warning("OPA invalid decision object; fail closed | trace=%s | result=%s", trace_id, result)
            return self._deny("OPA invalid decision; fail closed")

    @staticmethod
    def _deny(reason: str) -> PolicyDecision:
        return PolicyDecision(
            decision=Decision.DENY,
            reason=reason,
            constraints={},
            policy_ref="fail-closed",
        )


# ---------- Local Fallback Policy ----------

def _payment_amount_violation(args: Mapping[str, Any]) -> Optional[str]:
    """R2: engine-independent validation of a ``send_payment`` amount, run
    BEFORE any policy engine (OPA or the local fallback) is consulted, so no
    policy -- however it is written -- can turn a malformed amount into an
    ALLOW token. Returns a reason when the amount is unusable, else ``None``.

    A usable amount is present, is an ``int``/``float`` or a string that
    parses to one, is not a bool (``True`` would otherwise read as ``1``),
    and is finite and non-negative. Parseable numeric strings stay accepted
    (pre-existing behaviour); what a policy then does with them is its own
    decision (the canonical Rego requires a JSON number).
    """
    if "amount" not in args:
        return "amount is required"
    value = args["amount"]
    if isinstance(value, bool) or not isinstance(value, (int, float, str)):
        return f"amount must be a number, got {type(value).__name__}"
    try:
        number = float(value)
    except OverflowError:
        return "amount is outside the supported numeric range"
    except (TypeError, ValueError):
        return "amount is not a parseable number"
    if not math.isfinite(number) or number < 0:
        return "amount must be a finite, non-negative number"
    return None


class LocalFallbackPolicy:
    """
    Explicit non-production fallback.

    Used only when MCC_USE_OPA=false.
    Default operational posture should use OPA.
    """

    async def evaluate(self, *, req: EvaluateRequest) -> PolicyDecision:
        decision = Decision.DENY
        reason = "deny-by-default"
        constraints: Dict[str, Any] = {}

        if req.intent == "send_payment":
            amount = float(req.args.get("amount", 0))
            if not math.isfinite(amount) or amount < 0:
                # R2: -inf and negatives would otherwise satisfy ``<= 5000``.
                decision = Decision.DENY
                reason = "local fallback: amount must be a finite, non-negative number"
            elif amount <= 5000:
                decision = Decision.ALLOW
                reason = "local fallback: within safe limit"
            elif amount <= 10000:
                decision = Decision.ESCALATE
                reason = "local fallback: requires human approval"
            else:
                decision = Decision.DENY
                reason = "local fallback: amount exceeds policy limit"

        elif req.intent == "delete_user":
            decision = Decision.ESCALATE
            reason = "local fallback: high-risk action requires approval"

        elif req.intent == "delete_database":
            decision = Decision.DENY
            reason = "local fallback: destructive infrastructure action denied"

        return PolicyDecision(
            decision=decision,
            reason=reason,
            constraints=constraints,
            policy_ref="local-fallback",
        )


# ---------- Governance pipeline (Multi-Context Consensus + challenge) ----------

def _load_evaluator_keys(path: str) -> Dict[str, Any]:
    """Load ``{kid: Ed25519PublicKey}`` from an evaluator trust config (same JSON
    shape as the gateway trust set: ``issuers -> keys -> {kid, public_key_b64,
    not_after}``). Disabled issuers and expired keys are skipped. Returns ``{}``
    when no path / unreadable — governance simply stays disabled (fail-closed:
    no trusted evaluators means no quorum can ever be reached, so no ALLOW)."""
    path = (path or "").strip()
    if not path:
        return {}
    try:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
    except Exception:
        logger.error("evaluator trust config unreadable at %s; governance disabled", path)
        return {}
    now = int(time.time())
    keys: Dict[str, Any] = {}
    for issuer in data.get("issuers", []):
        if not issuer.get("enabled", True):
            continue
        for k in issuer.get("keys", []):
            na = k.get("not_after")
            if na is not None and now >= int(na):
                continue
            try:
                keys[k["kid"]] = public_key_from_b64(k["public_key_b64"])
            except Exception:
                continue
    return keys


def _quorum_reason(low: str) -> str:
    for key in ("veto", "expired", "duplicate", "untrusted", "forged",
                "mismatch", "below", "malformed", "no_consensus", "no consensus"):
        if key in low:
            return key.replace(" ", "_")
    return "rejected"


@dataclass
class GovernanceRegistries:
    """The four shared-state registries the wired pipeline depends on, plus the
    replay scope they provide (``process-local`` for in-memory, ``shared-redis``
    for Redis-backed)."""
    nonce: Any
    challenge: Any
    idempotency: Any
    velocity: Any
    replay_scope: str


def _build_governance_registries(backend: str, env: Mapping[str, str]) -> GovernanceRegistries:
    """Build the governance registries for the selected backend.

    * ``memory`` -> in-memory, **process-local** (single instance only).
    * ``redis``  -> Redis-backed, **shared across instances**. Requires
      ``MCC_REDIS_URL``; a missing/invalid URL raises (fail-closed startup) —
      there is NO silent fallback to in-memory in an enforcement deployment.
    """
    backend = (backend or "memory").strip().lower()
    if backend in ("memory", "inmemory", "in-memory"):
        return GovernanceRegistries(
            nonce=InMemoryNonceRegistry(),
            challenge=InMemoryChallengeRegistry(),
            idempotency=InMemoryIdempotencyRegistry(),
            velocity=InMemoryVelocityRegistry(),
            replay_scope="process-local",
        )
    if backend == "redis":
        # redis_client_from_env raises RedisConfigError when MCC_REDIS_URL is
        # absent; we surface that as a startup failure (no fallback).
        client = redis_client_from_env(env)
        return GovernanceRegistries(
            nonce=RedisNonceRegistry(client, namespace=redis_keys.prefix("nonce", env)),
            challenge=RedisChallengeRegistry(client, namespace=redis_keys.prefix("chal", env)),
            idempotency=RedisIdempotencyRegistry(client, namespace=redis_keys.prefix("idem", env)),
            velocity=RedisVelocityRegistry(client, namespace=redis_keys.prefix("vel", env)),
            replay_scope="shared-redis",
        )
    raise RuntimeError(
        f"unknown MCC_GOVERNANCE_BACKEND={backend!r}; expected 'memory' or 'redis'"
    )


class GovernancePipeline:
    """Wires the in-tree governance modules into the public ``/evaluate``
    entrypoint: gateway-issued **challenge** → N-of-M **quorum**
    (``ConsensusVerifier``) → **ExecutionGate** (signature + binding + one-time
    **nonce** consume) → **challenge** single-use consume → hash-chain
    **audit**, all orchestrated by the ``EnforcementCoordinator``. Fail-closed
    at every boundary.

    The shared-state registries (nonce / challenge / idempotency / velocity) are
    injected via ``GovernanceRegistries`` so the pipeline is single-instance
    (in-memory) or multi-instance (Redis-backed) depending on configuration —
    with no code path difference and no silent fallback.

    NIW honesty constraint — the runtime cryptographically verifies evaluator
    votes from **distinct trusted evaluator identities**: signatures, evaluator
    **identity uniqueness**, **trust membership**, **quorum (N-of-M)**, action
    **bindings**, token **expiry**, and **veto**. It does **NOT** guarantee
    organizational, operational, or model-level **independence** of those
    evaluators — that is a deployment/governance property outside the software's
    control.
    """

    def __init__(self, *, signing_key: SigningKey, engine: DecisionEngine, audit: AuditLog,
                 trusted_evaluators: Dict[str, Any], threshold: int, audience: str,
                 challenge_ttl: int, registries: GovernanceRegistries,
                 integrity_monitor: Optional[Any] = None,
                 time_source: Optional[Any] = None) -> None:
        self.engine = engine
        self.policy_hash = engine.policy_hash
        self.threshold = threshold
        self.evaluator_count = len(trusted_evaluators)
        self.replay_scope = registries.replay_scope
        self.verifier = ConsensusVerifier(
            trusted_keys=trusted_evaluators, policy=ConsensusPolicy(threshold=threshold))
        self.nonce_registry = registries.nonce
        self.gate = ExecutionGate(
            trusted_keys={signing_key.kid: signing_key.public_key()}, audience=audience,
            nonce_registry=self.nonce_registry, policy_hash=engine.policy_hash,
            time_source=time_source)
        # One clock for the gate, the challenge, the coordinator and token
        # issuance (MCC_TIME_TRUST_BACKEND; refused as "local" in enforcement).
        self.time_source = self.gate.time_source
        self.challenges = ChallengeService(
            registries.challenge, default_ttl_seconds=challenge_ttl, time_source=self.time_source)
        # require_consensus + require_challenge => no actuation without a valid
        # quorum bound to a gateway-issued, single-use challenge.
        self.coordinator = EnforcementCoordinator(
            gate=self.gate, idempotency=registries.idempotency,
            velocity=registries.velocity, audit=audit, profiles=ProfileRegistry(),
            consensus_verifier=self.verifier, require_consensus=True,
            challenges=self.challenges, require_challenge=True,
            # Votes and the challenge are re-checked against the token's tenant.
            bind_consensus_tenant=True,
            integrity_monitor=integrity_monitor,
            time_source=self.time_source)

    async def issue_challenge(self, *, actor: str, action: str, resource: Optional[str],
                              args: Dict[str, Any], tenant_id: str):
        # Issued to (tenant, principal): the coordinator consumes it only for a
        # token of that tenant, and votes must carry the same tenant_id. Two
        # deployments for different tenants on one Redis and evaluator pool
        # cannot use each other's evidence.
        rec = await self.challenges.issue(
            action=action, actor=actor, resource=resource,
            payload_hash=hash_payload(args), policy_hash=self.policy_hash,
            tenant_id=tenant_id, principal_id=actor)
        CHALLENGE.labels(result="issued").inc()
        return rec

    async def decide(self, *, actor: str, action: str, resource: Optional[str],
                     args: Dict[str, Any], verdict: str, constraints: Dict[str, Any],
                     challenge_id: Optional[str], votes: Optional[List[Dict[str, Any]]],
                     audit_ref: Optional[str], idempotency_key: Optional[str] = None,
                     tenant_id: Optional[str] = None):
        """Run the full pipeline for an ALLOW/CONSTRAIN policy verdict.
        Returns ``(ok, token_or_None, reason, evidence_or_None)``. Any missing or
        invalid challenge/quorum/gate/nonce condition fails closed → ``ok=False``.

        ``idempotency_key`` is the caller-supplied stable logical-operation
        identity (Round 25 remediation): it is never generated here -- the
        wired ``EnforcementCoordinator`` now fails closed (BLOCKED) on any
        missing/empty/whitespace idempotency_key before the executor could
        ever run, so a caller that omits it simply never actuates.

        ``tenant_id`` (PR #105 remediation) is the trusted server-side
        tenant/security-domain identity ``evaluate()`` already resolved from
        the authenticated caller (``get_tenant``) -- never generated here,
        never taken from ``args``. The same wired coordinator fails closed
        on any missing/empty/whitespace ``tenant_id`` claim, alongside
        ``idempotency_key``."""
        if not challenge_id or not votes:
            QUORUM.labels(result="fail").inc()
            EVALUATOR_REJECTED.labels(reason="no_evidence").inc()
            return False, None, "no challenge / quorum evidence supplied; fail-closed", None
        # Resolve + re-bind the challenge before issuing any token.
        rec = await self.challenges.get(challenge_id)
        if rec is None:
            CHALLENGE.labels(result="unknown").inc()
            return False, None, "challenge unknown or expired; fail-closed", None
        if rec.state != "ISSUED":
            CHALLENGE.labels(result="not_open").inc()
            return False, None, f"challenge not open (state {rec.state}); fail-closed", None
        if (rec.action != action or rec.actor != actor or rec.resource != resource
                or rec.payload_hash != hash_payload(args) or rec.policy_hash != self.policy_hash
                or not tenant_id or rec.tenant_id != tenant_id):
            CHALLENGE.labels(result="mismatch").inc()
            return False, None, "challenge binding mismatch; fail-closed", None

        token = self.engine.issue_token(
            now=await self.time_source.now(),
            verdict=verdict, subject=actor, action=action, payload=args,
            constraints=constraints, nonce=rec.nonce, actor_id=actor, resource_id=resource,
            auth_claims={"challenge_id": challenge_id}, audit_ref=audit_ref,
            idempotency_key=idempotency_key, tenant_id=tenant_id)

        async def grant():
            return "authorized"

        result = await self.coordinator.enforce(
            token=token, action=action, payload=args, executor=grant,
            request_binding={"actor_id": actor, "resource_id": resource, "tenant_id": tenant_id},
            consensus_votes=votes)

        if result.status == ActuationStatus.EXECUTED:
            QUORUM.labels(result="pass").inc()
            CHALLENGE.labels(result="consumed").inc()
            evidence = {
                "threshold": self.threshold,
                "evaluator_pool": self.evaluator_count,
                "verified": True,
                "claim": ("cryptographically verified evaluator votes from distinct "
                          "trusted evaluator identities; NOT a guarantee of evaluator "
                          "independence"),
            }
            return True, token, "governance verified", evidence

        reason = result.reason or "governance denied"
        low = reason.lower()
        if "nonce" in low or "replay" in low:
            NONCE_REPLAY.inc()
        if any(t in low for t in ("consensus", "quorum", "evaluator", "veto", "no_consensus")):
            QUORUM.labels(result="fail").inc()
            EVALUATOR_REJECTED.labels(reason=_quorum_reason(low)).inc()
        if "challenge" in low:
            CHALLENGE.labels(result="reject").inc()
        return False, None, reason, None


# ---------- MCC Core ----------

IDEM_CACHE_MAX_ENTRIES = 10_000


class MCC:
    def __init__(self) -> None:
        self._lock = asyncio.Lock()
        # (tenant, principal, idempotency_key) ->
        #     (expires_at_unix, (operation_digest, response));
        # entries live no longer than a token
        self._idem_cache: Dict[tuple, tuple] = {}
        self.opa = OPAAdapter(
            base_url=settings.opa_url,
            data_path=settings.opa_data_path,
            timeout_seconds=settings.opa_timeout_seconds,
        )
        self.local_fallback = LocalFallbackPolicy()

        if settings.signing_key_path:
            self.signing_key = SigningKey.from_pem_file(
                settings.signing_key_path, settings.signing_key_id
            )
        elif settings.allow_ephemeral_signing_key:
            self.signing_key = SigningKey.generate(settings.signing_key_id)
            logger.warning("using an ephemeral Ed25519 dev key (not a production posture)")
        else:
            raise RuntimeError(
                "MCC_SIGNING_KEY_PATH is not set. Create a key with "
                "scripts/generate_signing_key.py, or for local development set "
                "MCC_ALLOW_EPHEMERAL_SIGNING_KEY=true"
            )

        self.audit = AuditLog(settings.audit_log_path)
        # Audit-chain integrity: verified before startup completes and then
        # periodically (startup hook below). Mandatory in enforcement mode,
        # opt-in elsewhere (MCC_REQUIRE_AUDIT_INTEGRITY).
        # The trusted clock of this service (MCC_TIME_TRUST_BACKEND). A
        # misconfigured one refuses startup; enforcement refuses "local".
        self.time_source = trusted_time_source_from_env(os.environ)
        self.integrity_monitor = required_integrity_monitor(
            os.environ, self.audit, service="main.py", log_name="main",
            time_source=self.time_source)

        # No trusted policy bundle -> no decision engine -> no tokens (fail-closed).
        self.engine: Optional[DecisionEngine] = None
        try:
            self.policy_bundle: Optional[PolicyBundle] = PolicyBundle.from_file(
                settings.policy_bundle_path, settings.policy_id,
                expected_hash=settings.policy_expected_hash.strip() or None,
            )
            self.engine = DecisionEngine(
                signing_key=self.signing_key,
                issuer=settings.token_issuer,
                audience=settings.token_audience,
                policy_id=self.policy_bundle.policy_id,
                policy_hash=self.policy_bundle.policy_hash,
                token_ttl_seconds=settings.token_ttl_seconds,
            )
        except PolicyBundleError:
            raise                              # not the approved policy: do not start
        except Exception:
            self.policy_bundle = None
            logger.warning(
                "policy bundle unavailable at %s; decision tokens will not be "
                "issued (fail-closed)",
                settings.policy_bundle_path,
            )

        # --- governance pipeline (Multi-Context Consensus + challenge) ---
        # Active only when a usable evaluator trust set AND a policy bundle (for
        # the policy_hash binding) are present. Otherwise the runtime serves the
        # base policy-decision layer and reports governance as disabled.
        self.governance: Optional[GovernancePipeline] = None
        trusted = _load_evaluator_keys(settings.consensus_trust_config)
        if trusted and self.engine is not None:
            # Build the shared-state registries for the configured backend.
            # MCC_GOVERNANCE_BACKEND=redis requires MCC_REDIS_URL and fails
            # closed at startup if absent (no silent in-memory fallback).
            registries = _build_governance_registries(settings.governance_backend, os.environ)
            self.governance = GovernancePipeline(
                signing_key=self.signing_key, engine=self.engine, audit=self.audit,
                trusted_evaluators=trusted, threshold=settings.consensus_threshold,
                audience=settings.token_audience, challenge_ttl=settings.challenge_ttl_seconds,
                registries=registries, integrity_monitor=self.integrity_monitor,
                time_source=self.time_source,
            )
            logger.info(
                "governance ACTIVE | evaluators=%d | threshold=%d | backend=%s | replay_scope=%s",
                len(trusted), settings.consensus_threshold,
                settings.governance_backend, registries.replay_scope,
            )
        elif settings.require_governance:
            raise RuntimeError(
                "MCC_REQUIRE_GOVERNANCE is set but no usable governance config "
                "(MCC_CONSENSUS_TRUST_CONFIG + a loadable policy bundle); refusing "
                "fail-open startup"
            )
        else:
            logger.warning(
                "governance layer disabled (no evaluator trust set / policy bundle); "
                "/evaluate runs base policy-decision mode"
            )

    def _trace(self, session_id: str) -> str:
        return hashlib.sha256((session_id + str(uuid.uuid4())).encode()).hexdigest()[:12]

    @staticmethod
    def _operation_digest(req: EvaluateRequest) -> Optional[str]:
        """The operation an idempotency key stands for: the exact action,
        resource and args, in the canonical form the decision token signs.
        ``None`` when the args cannot be canonicalized: such a request is
        never served from the cache and never stored in it."""
        try:
            return hash_payload({"action": req.intent, "resource": req.resource,
                                 "args": req.args})
        except Exception:
            return None

    def _idem_get(self, key: tuple) -> Optional[tuple]:
        """The live ``(operation_digest, response)`` stored for ``key``."""
        entry = self._idem_cache.get(key)
        if entry is None:
            return None
        expires_at, stored = entry
        if time.time() >= expires_at:
            self._idem_cache.pop(key, None)
            return None
        return stored

    async def _idem_conflict(self, *, tenant: str, req: EvaluateRequest, trace_id: str,
                             digest: Optional[str]) -> EvaluateResponse:
        """The key already stands for a DIFFERENT operation: DENY, no token.
        The stored entry is left as it is, so the original operation keeps
        its answer. The refusal is audited; an unwritable audit log does not
        change it."""
        reason = ("IDEMPOTENCY_KEY_CONFLICT: idempotency_key was already used for a "
                  "different operation; fail-closed")
        try:
            async with self._lock:
                self.audit.append(
                    {
                        "tenant": tenant,
                        "session_id": req.session_id,
                        "intent": req.intent,
                        "operation_digest": digest,
                        "decision": Decision.DENY.value,
                        "reason": reason,
                        "trace_id": trace_id,
                        "policy_engine": "idempotency",
                        "policy_ref": "idempotency-conflict",
                    }
                )
        except Exception:
            logger.error("audit write failed on idempotency conflict | trace=%s", trace_id)
        DECISIONS.labels(decision=Decision.DENY.value).inc()
        logger.warning("DENY | intent=%s | trace=%s | reason=%s", req.intent, trace_id, reason)
        return EvaluateResponse(
            decision=Decision.DENY,
            trace_id=trace_id,
            reason=reason,
            policy_engine="idempotency",
            policy_ref="idempotency-conflict",
        )

    def _idem_put(self, key: tuple, digest: str, result: EvaluateResponse) -> None:
        if len(self._idem_cache) >= IDEM_CACHE_MAX_ENTRIES:
            now = time.time()
            for stale in [k for k, (exp, _) in self._idem_cache.items() if exp <= now]:
                self._idem_cache.pop(stale, None)
            while len(self._idem_cache) >= IDEM_CACHE_MAX_ENTRIES:
                self._idem_cache.pop(next(iter(self._idem_cache)))
        self._idem_cache[key] = (time.time() + settings.token_ttl_seconds, (digest, result))

    async def evaluate(self, tenant: str, req: EvaluateRequest,
                       actor: Optional[str] = None) -> EvaluateResponse:
        trace_id = self._trace(req.session_id)
        actor = actor or f"agent/{req.session_id}"
        # Audit-chain integrity first: while the chain is not verified HEALTHY
        # no decision token is issued -- not even a cached one. Nothing is
        # cached or written to the chain in doubt.
        integrity_reason = await integrity_refusal(self.integrity_monitor)
        if integrity_reason is not None:
            DECISIONS.labels(decision=Decision.DENY.value).inc()
            return EvaluateResponse(
                decision=Decision.DENY, trace_id=trace_id, reason=integrity_reason,
                constraints={}, policy_engine="audit-integrity", policy_ref="fail-closed")
        # F1b: the response cache is per (tenant, PRINCIPAL, key) -- a cached
        # decision token is never served to another principal. A tuple, not a
        # joined string: ids and keys may themselves contain the separator.
        idem_cache_key = (tenant, actor, req.idempotency_key)
        # The cached answer is valid ONLY for the operation it was given for.
        operation_digest = self._operation_digest(req) if req.idempotency_key else None

        if req.idempotency_key:
            stored = self._idem_get(idem_cache_key)
            if stored is not None:
                if operation_digest is None or stored[0] != operation_digest:
                    return await self._idem_conflict(
                        tenant=tenant, req=req, trace_id=trace_id, digest=operation_digest)
                return stored[1]

        violation = (_payment_amount_violation(req.args)
                     if req.intent == "send_payment" else None)
        if violation is not None:
            # R2: rejected before ANY policy engine sees it; still audited below.
            policy_decision = PolicyDecision(
                decision=Decision.DENY,
                reason=f"input validation: {violation}; fail-closed",
                constraints={},
                policy_ref="input-validation",
            )
            policy_engine = "input-validation"
        elif settings.use_opa:
            policy_decision = await self.opa.evaluate(
                tenant=tenant,
                trace_id=trace_id,
                req=req,
            )
            policy_engine = "opa"
        else:
            policy_decision = await self.local_fallback.evaluate(req=req)
            policy_engine = "local-fallback"

        # Audit before any authority is released: no audit record, no token.
        try:
            async with self._lock:
                audit_entry = self.audit.append(
                    {
                        "tenant": tenant,
                        "session_id": req.session_id,
                        "intent": req.intent,
                        "args_hash": hash_payload(req.args),
                        "decision": policy_decision.decision.value,
                        "reason": policy_decision.reason,
                        "trace_id": trace_id,
                        "policy_engine": policy_engine,
                        "policy_ref": policy_decision.policy_ref,
                    }
                )
        except Exception:
            logger.error("audit write failed; fail closed | trace=%s", trace_id)
            policy_decision = PolicyDecision(
                decision=Decision.DENY,
                reason="audit unavailable; fail closed",
                constraints={},
                policy_ref="fail-closed",
            )
            audit_entry = None

        decision_token: Optional[Dict[str, Any]] = None
        quorum_evidence: Optional[Dict[str, Any]] = None
        if policy_decision.decision in (Decision.ALLOW, Decision.CONSTRAIN):
            if self.governance is not None:
                # FULL pipeline: a policy ALLOW/CONSTRAIN is only authority if it
                # also passes challenge + N-of-M quorum + gate (nonce) + audit.
                # Any failure fails closed -> DENY (no verified decision, no
                # execution).
                ok, token, gov_reason, quorum_evidence = await self.governance.decide(
                    actor=actor,
                    action=req.intent,
                    resource=req.resource,
                    args=req.args,
                    verdict=policy_decision.decision.value,
                    constraints=policy_decision.constraints,
                    challenge_id=req.challenge_id,
                    votes=req.votes,
                    audit_ref=audit_entry["hash"] if audit_entry else None,
                    idempotency_key=req.idempotency_key,
                    tenant_id=tenant,
                )
                if ok:
                    decision_token = token
                else:
                    decision_token = None
                    policy_decision = PolicyDecision(
                        decision=Decision.DENY,
                        reason=gov_reason,
                        constraints={},
                        policy_ref="fail-closed",
                    )
                    try:
                        async with self._lock:
                            self.audit.append(
                                {
                                    "tenant": tenant,
                                    "intent": req.intent,
                                    "decision": Decision.DENY.value,
                                    "reason": f"governance denied: {gov_reason}",
                                    "trace_id": trace_id,
                                }
                            )
                    except Exception:
                        logger.error("audit write failed on governance downgrade | trace=%s", trace_id)
            else:
                # Base mode (governance not configured): policy decision + token.
                try:
                    if self.engine is None:
                        raise RuntimeError("decision engine unavailable")
                    decision_token = self.engine.issue_token(
                        now=await self.time_source.now(),
                        verdict=policy_decision.decision.value,
                        subject=actor,
                        action=req.intent,
                        payload=req.args,
                        constraints=policy_decision.constraints,
                        audit_ref=audit_entry["hash"] if audit_entry else None,
                        tenant_id=tenant,
                    )
                except Exception:
                    logger.error(
                        "decision token issuance failed; fail closed | trace=%s", trace_id
                    )
                    decision_token = None
                    policy_decision = PolicyDecision(
                        decision=Decision.DENY,
                        reason="decision token unavailable; fail closed",
                        constraints={},
                        policy_ref="fail-closed",
                    )
                    try:
                        async with self._lock:
                            self.audit.append(
                                {
                                    "tenant": tenant,
                                    "intent": req.intent,
                                    "decision": Decision.DENY.value,
                                    "reason": "token issuance failed; downgraded to DENY",
                                    "trace_id": trace_id,
                                }
                            )
                    except Exception:
                        logger.error("audit write failed on downgrade | trace=%s", trace_id)

        result = EvaluateResponse(
            decision=policy_decision.decision,
            trace_id=trace_id,
            reason=policy_decision.reason,
            constraints=policy_decision.constraints,
            policy_engine=policy_engine,
            policy_ref=policy_decision.policy_ref,
            decision_token=decision_token,
            quorum=quorum_evidence,
        )

        if req.idempotency_key and operation_digest is not None:
            # Re-checked with no await before the store: a concurrent request
            # may have claimed the key for another operation while this one was
            # being evaluated. This request's token is then never released.
            stored = self._idem_get(idem_cache_key)
            if stored is not None and stored[0] != operation_digest:
                return await self._idem_conflict(
                    tenant=tenant, req=req, trace_id=trace_id, digest=operation_digest)
            self._idem_put(idem_cache_key, operation_digest, result)

        DECISIONS.labels(decision=result.decision.value).inc()

        logger.info(
            "%s | intent=%s | trace=%s | engine=%s | reason=%s",
            result.decision.value,
            req.intent,
            trace_id,
            policy_engine,
            result.reason,
        )

        return result

    async def issue_challenge(self, tenant: str, req: ChallengeRequest,
                              actor: Optional[str] = None) -> ChallengeResponse:
        if self.governance is None:
            raise HTTPException(
                status_code=409,
                detail="governance layer not configured; challenge unavailable",
            )
        rec = await self.governance.issue_challenge(
            actor=actor or f"agent/{req.session_id}", action=req.intent,
            resource=req.resource, args=req.args, tenant_id=tenant,
        )
        view = rec.public_view()
        logger.info("challenge issued | id=%s | intent=%s", view["challenge_id"], req.intent)
        return ChallengeResponse(**view)


mcc = MCC()


# ---------- FastAPI ----------

app = FastAPI(
    title="MCC-Core Execution Governance Runtime",
    version=RUNTIME_VERSION,
    description=(
        "MCC-Core runtime with real OPA/Rego policy adapter, fail-closed "
        "evaluation, Ed25519-signed decision tokens, and the full governance "
        "pipeline (challenge -> N-of-M quorum -> gate -> nonce -> audit) on "
        "/evaluate when an evaluator trust set is configured."
    ),
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)
install_agent_auth(app, AGENT_CREDENTIALS)


@app.on_event("startup")
async def _start_audit_integrity_monitor() -> None:
    if mcc.integrity_monitor is not None:
        mcc.integrity_monitor.start_periodic_verification()


@app.on_event("shutdown")
async def _stop_audit_integrity_monitor() -> None:
    if mcc.integrity_monitor is not None:
        await mcc.integrity_monitor.stop_periodic_verification()


# ---------- API ----------
#
# Authority is carried by the Ed25519-signed decision token inside the
# response body (ALLOW / CONSTRAIN only). There is no transport-level
# symmetric signature: verification happens at the execution gate.

@app.post("/evaluate/challenge", response_model=ChallengeResponse)
async def evaluate_challenge(req: ChallengeRequest, tenant_ctx: Dict[str, str] = Depends(get_tenant)):
    # Phase A — Propose / Challenge: the gateway issues the one-time, nonce-bound
    # challenge for this exact (actor, action, resource, payload, policy). The
    # client gathers evaluator votes bound to it, then calls POST /evaluate.
    actor = _actor_for(tenant_ctx, req.session_id)       # F1b: before any challenge
    return await mcc.issue_challenge(tenant_ctx["tenant"], req, actor=actor)


@app.post("/evaluate", response_model=EvaluateResponse)
async def evaluate(req: EvaluateRequest, tenant_ctx: Dict[str, str] = Depends(get_tenant)):
    # Phase B — Verify / Decide: policy decision AND (when governance is active)
    # N-of-M quorum over cryptographically verified evaluator votes from distinct
    # trusted evaluator identities -> ExecutionGate -> nonce consume -> challenge
    # consume -> hash-chain audit. Fail-closed throughout.
    actor = _actor_for(tenant_ctx, req.session_id)       # F1b: before policy/audit/token
    with LATENCY.time():
        return await mcc.evaluate(tenant_ctx["tenant"], req, actor=actor)


@app.get("/health")
async def health():
    opa_status = "disabled"
    if settings.use_opa:
        try:
            async with httpx.AsyncClient(timeout=0.75, verify=httpx_client_context()) as client:
                r = await client.get(f"{settings.opa_url.rstrip('/')}/health")
                opa_status = "ok" if r.status_code == 200 else f"error:{r.status_code}"
        except Exception:
            opa_status = "unreachable"

    integrity = "not required"
    if mcc.integrity_monitor is not None:
        state = await mcc.integrity_monitor.current_state()
        integrity = str(getattr(state, "value", state))
    return {
        "status": "ok",
        "version": RUNTIME_VERSION,
        "audit_integrity": integrity,
        "policy_engine": "opa" if settings.use_opa else "local-fallback",
        "opa_status": opa_status,
        "fail_closed": True,
        "signing": {
            "algorithm": "Ed25519",
            "kid": mcc.signing_key.kid,
            "public_key_b64": mcc.signing_key.public_key_b64(),
            "ephemeral_key": not bool(settings.signing_key_path),
        },
        "policy_bundle": (
            {
                "policy_id": mcc.policy_bundle.policy_id,
                "policy_hash": mcc.policy_bundle.policy_hash,
            }
            if mcc.policy_bundle
            else "unavailable (tokens not issued; fail-closed)"
        ),
        "governance": (
            {
                "active": True,
                "evaluator_pool": mcc.governance.evaluator_count,
                "threshold": mcc.governance.threshold,
                "pipeline": "challenge -> quorum -> gate -> nonce -> audit",
                "replay_scope": mcc.governance.replay_scope,
                "replay_scope_note": (
                    "shared-redis: nonce/challenge/idempotency/velocity state is "
                    "shared across instances (multi-instance enforcement)"
                    if mcc.governance.replay_scope == "shared-redis"
                    else "process-local: in-memory registries; replay/idempotency/"
                         "velocity are single-instance only, not shared across "
                         "processes/hosts (set MCC_GOVERNANCE_BACKEND=redis + "
                         "MCC_REDIS_URL for multi-instance)"
                ),
                "claim": "cryptographically verified evaluator votes from distinct "
                         "trusted evaluator identities; not a guarantee of evaluator "
                         "independence",
            }
            if mcc.governance is not None
            else {"active": False, "mode": "base policy-decision (no evaluator trust set)"}
        ),
    }


@app.get("/metrics")
async def metrics():
    return Response(generate_latest(), media_type="text/plain")


# ---------- Run ----------

if __name__ == "__main__":
    import uvicorn

    uvicorn.run(app, host="0.0.0.0", port=8000)
