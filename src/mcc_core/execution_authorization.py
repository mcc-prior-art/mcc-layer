"""The executor's own check of the signed decision token.

``ExecutionGate`` decides whether a token may actuate. An executor is reached
only after it, but an executor that trusts its caller turns any code path to it
into an unsigned one: ``{"decision": "ALLOW", "action": ...}`` used to be
enough. An executor holding this verifier performs a side effect only for a
token that is signed by a trusted key and names exactly this action and payload.

It does not replace the gate. Shared replay protection, consensus, approvals,
idempotency and limits stay there; here a token is accepted once per process.
"""

from __future__ import annotations

from typing import Any, Dict, Mapping, Optional

from .core import EXECUTABLE_VERDICTS
from .signing import hash_action, hash_payload, verify_token
from .trusted_time import LocalTimeSource, TimeTrustError, TrustedTimeSource

_EXECUTABLE = tuple(v.value for v in EXECUTABLE_VERDICTS)


class UnauthorizedExecution(Exception):
    """An executor was invoked without a verified MCC authorization."""


class ExecutionAuthorizationVerifier:
    def __init__(self, *, trusted_keys: Mapping[str, Any], audience: str, policy_hash: str,
                 time_source: Optional[TrustedTimeSource] = None) -> None:
        self._trusted_keys = trusted_keys
        self._audience = audience
        self._policy_hash = policy_hash
        self._time_source = time_source or LocalTimeSource()
        self._used: Dict[str, int] = {}      # token id -> exp

    async def require(self, token: Any, *, action: str, payload: Any) -> None:
        """Return only for a valid, unused token for exactly this operation."""
        try:
            reason = await self._refusal(token, action, payload)
        except Exception:  # noqa: BLE001 - any failure to verify is a refusal
            reason = "AUTHORIZATION_ERROR"
        if reason is not None:
            raise UnauthorizedExecution(
                f"{reason}: executor invoked without a verified MCC decision token; refused")

    async def _refusal(self, token: Any, action: str, payload: Any) -> Optional[str]:
        if not isinstance(token, dict):
            return "NO_TOKEN"
        key = self._trusted_keys.get(token.get("kid"))
        if key is None:
            return "UNTRUSTED_KEY"
        if not verify_token(token, key):
            return "INVALID_SIGNATURE"
        if token.get("aud") != self._audience:
            return "AUDIENCE_MISMATCH"
        if token.get("policy_hash") != self._policy_hash:
            return "POLICY_HASH_MISMATCH"
        if token.get("decision") not in _EXECUTABLE:
            return "NON_EXECUTABLE_VERDICT"
        if token.get("action_hash") != hash_action(action):
            return "ACTION_HASH_MISMATCH"
        if token.get("payload_hash") != hash_payload(payload):
            return "PAYLOAD_HASH_MISMATCH"
        try:
            now = await self._time_source.now()
        except TimeTrustError as exc:
            return str(exc.reason)
        nbf, exp, jti = token.get("nbf"), token.get("exp"), token.get("jti")
        if type(nbf) is not int or type(exp) is not int or not isinstance(jti, str) or not jti:
            return "INVALID_TOKEN_CLAIMS"
        if not nbf <= now < exp:
            return "TOKEN_NOT_CURRENT"
        # No await from here on: checking and marking the id is one step.
        if jti in self._used:
            return "TOKEN_ALREADY_USED"
        self._used = {j: e for j, e in self._used.items() if e > now}
        self._used[jti] = exp
        return None


class VerifiesAuthorization:
    """Mixin for executors: refuses everything until a verifier is bound."""

    _authorization: Optional[ExecutionAuthorizationVerifier] = None

    def bind_authorization(self, verifier: ExecutionAuthorizationVerifier) -> None:
        """Set the trust this executor checks tokens against. Once only: code
        that merely holds the executor cannot swap in its own key."""
        if self._authorization is not None:
            raise RuntimeError("executor authorization is already bound")
        self._authorization = verifier

    async def _require_authorization(self, token: Any, *, action: str, payload: Any) -> None:
        if self._authorization is None:
            raise UnauthorizedExecution(
                "NO_VERIFIER: executor has no trusted keys to verify a decision token; refused")
        await self._authorization.require(token, action=action, payload=payload)
