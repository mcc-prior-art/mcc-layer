"""Operators that sign their requests instead of sending a shared key.

The operator key (``X-Operator-Key``) approves escalations and revokes
credentials. As a bearer key it works for whoever has a copy, the gateway
itself holds it, and the audit chain cannot say who used it.

``MCC_OPERATOR_CREDENTIALS_CONFIG`` names a registry of operators instead::

    {"operators": [{"credential_id": "op-anna-1", "tenant_id": "pilot",
                    "principal_id": "operator/anna", "public_key": "<base64>",
                    "status": "active"}]}

Header ``MCC-Operator-Signature`` has the format of the agents' header
(:mod:`mcc_core.agent_signature`) with ``typ`` ``mcc-operator-request/1``, so
neither passes as the other. The same rules apply: one deployment, one route,
one body, one use, within seconds. Nobody can be an agent and an operator, and
once operators are registered there is no shared operator key.
"""
from __future__ import annotations

import json
import os
from typing import Any, Mapping, Optional

from .agent_identity import AgentCredentialConfigError, AgentCredentialRegistry
from .agent_signature import (
    AgentRequestVerifier,
    _MAX_HEADER_BYTES,
    _read_body,
    _refuse,
    _revoked,
    _target,
    agent_revocations_from_env,
)

HEADER = "MCC-Operator-Signature"
REQUEST_TYPE = "mcc-operator-request/1"
_SCOPE_KEY = "mcc.signed_operator"


def operator_registry_from_env(env: Mapping[str, str]) -> Optional[AgentCredentialRegistry]:
    path = (env.get("MCC_OPERATOR_CREDENTIALS_CONFIG") or "").strip()
    if not path:
        return None
    try:
        with open(path, "r", encoding="utf-8") as f:
            config = json.load(f)
    except (OSError, ValueError) as exc:
        raise AgentCredentialConfigError(f"cannot load operator credential config {path!r}: {exc}") from exc
    if not isinstance(config, dict) or set(config) != {"operators"} or not isinstance(config["operators"], list):
        raise AgentCredentialConfigError('operator credential config must be {"operators": [...]}')
    if not config["operators"]:
        raise AgentCredentialConfigError("operator credential config registers nobody")
    if any(isinstance(entry, dict) and "key_sha256" in entry for entry in config["operators"]):
        raise AgentCredentialConfigError("an operator signs; key_sha256 is not possible")
    return AgentCredentialRegistry(config["operators"])


class OperatorAuthMiddleware:
    """Verifies the header, or refuses the request that carries a bad one."""

    def __init__(self, app: Any, *, verifier: AgentRequestVerifier, revocations: Any) -> None:
        self.app = app
        self.verifier = verifier
        self.revocations = revocations

    async def __call__(self, scope, receive, send) -> None:
        values = [] if scope["type"] != "http" else [
            v for k, v in scope["headers"] if k.lower() == HEADER.lower().encode()]
        if not values:
            return await self.app(scope, receive, send)
        if len(values) > 1:
            return await _refuse(send, 401, "OPERATOR_CREDENTIALS_AMBIGUOUS")
        if len(values[0]) > _MAX_HEADER_BYTES:
            return await _refuse(send, 401, "AGENT_SIGNATURE_MALFORMED")
        error, token = await self.verifier.claims(
            values[0].decode("latin-1"), method=scope["method"], target=_target(scope))
        if error is not None:
            return await _refuse(send, 401, error)
        body, receive = await _read_body(receive, send)
        if body is None:
            return None
        resolution = await self.verifier.accept(token, body)
        if resolution.agent is None:
            status = 403 if resolution.error == "AGENT_CREDENTIAL_REVOKED" else 401
            return await _refuse(send, status, resolution.error)
        if await _revoked(self.revocations, send, resolution.agent.credential_id):
            return None
        await self.app({**scope, _SCOPE_KEY: resolution.agent}, receive, send)


def install_operator_auth(app: Any, *, operator_key: Optional[str],
                          agents: Optional[AgentCredentialRegistry],
                          env: Optional[Mapping[str, str]] = None) -> Optional[AgentCredentialRegistry]:
    """The operators of ``app``, or None if it uses the shared key. Called
    wherever operator routes are mounted; the first call decides."""
    env = os.environ if env is None else env
    if hasattr(app.state, "mcc_operators"):
        operators = app.state.mcc_operators
    else:
        operators = operator_registry_from_env(env)
    if operators is None:
        app.state.mcc_operators = None
        return None
    if operator_key:
        raise AgentCredentialConfigError(
            "operators are registered to sign their requests and a shared operator key is set too; "
            "remove the shared key, it would approve anything without a signature")
    if agents is not None and operators.overlaps(agents):
        raise AgentCredentialConfigError(
            "a credential id, key or principal is registered both as an operator and as an agent: "
            "an agent could approve its own requests")
    if hasattr(app.state, "mcc_operators"):
        return operators
    from .nonce import nonce_registry_from_env
    from .trusted_time import trusted_time_source_from_env
    verifier = AgentRequestVerifier(
        registry=operators, audience=env.get("MCC_AGENT_SIGNATURE_AUDIENCE") or "",
        nonce_registry=nonce_registry_from_env(env), time_source=trusted_time_source_from_env(env),
        request_type=REQUEST_TYPE)
    revocations = getattr(app.state, "mcc_agent_revocations", None) or agent_revocations_from_env(env)
    app.add_middleware(OperatorAuthMiddleware, verifier=verifier, revocations=revocations)
    app.state.mcc_agent_revocations = revocations
    app.state.mcc_operators = operators
    return operators


def signed_operator(scope: Mapping[str, Any], *, tenant_id: str) -> Optional[str]:
    """The operator who signed this request for ``tenant_id``, or None."""
    operator = scope.get(_SCOPE_KEY)
    return operator.principal_id if operator is not None and operator.tenant_id == tenant_id else None
