"""Signed agent requests: proof of possession for an agent's identity.

A bearer key identifies whoever presents it, so a copied key is a copied
identity. An agent registered with an Ed25519 ``public_key`` has no bearer key
at all. It signs every request instead, and only the public half is on the
server, in transit or in a log.

Header ``MCC-Agent-Signature``: base64url of the canonical JSON of ::

    {"typ": "mcc-agent-request/1", "kid": <credential_id>, "aud": <deployment>,
     "method": "POST", "target": "/mandates/execute", "body_sha256": "sha256:...",
     "iat": ..., "exp": ..., "jti": <unique>, "sig": <Ed25519 over the rest>}

The body hash covers the action, payload, transaction, idempotency key and the
mandate, approval or votes in the request, because all of them are in the body.
A captured request is good for one use, on the same deployment, route and body,
within ``MAX_LIFETIME_SECONDS``. After the original arrived it is good for none.

This authenticates; it grants nothing. Every check that follows a bearer
credential follows a signature too.

:class:`AgentSignatureMiddleware` verifies the header before the application
sees the request and records the agent for :func:`resolve_caller`. Without the
middleware the header has no effect, and no key can replace it. This module only
verifies; agents sign with ``mcc_client.request_signing``.
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
import re
from typing import Any, Mapping, Optional
from urllib.parse import quote

from .agent_identity import AgentCredentialConfigError, AgentCredentialRegistry, Resolution
from .signing import canonical_bytes, verify_token
from .trusted_time import LocalTimeSource, TimeTrustError, TrustedTimeSource

HEADER = "MCC-Agent-Signature"
REQUEST_TYPE = "mcc-agent-request/1"
MAX_LIFETIME_SECONDS = 60
CLOCK_SKEW_SECONDS = 5
MAX_BODY_BYTES = 1024 * 1024
_MAX_HEADER_BYTES = 4096
_CLAIMS = {"typ", "kid", "aud", "method", "target", "body_sha256", "iat", "exp", "jti", "sig"}
_JTI = re.compile(r"[A-Za-z0-9_-]{16,64}")
_SCOPE_KEY = "mcc.signed_agent"


class AgentRequestVerifier:
    """Checks one signed request. Refuses whatever it cannot establish."""

    def __init__(self, *, registry: AgentCredentialRegistry, audience: str, nonce_registry: Any,
                 time_source: Optional[TrustedTimeSource] = None) -> None:
        if not isinstance(audience, str) or not audience.strip():
            raise AgentCredentialConfigError(
                "agents with a public_key are registered, but MCC_AGENT_SIGNATURE_AUDIENCE is not "
                "set: a request signed for another deployment would be accepted here")
        self.registry = registry
        self._audience = audience
        self._nonces = nonce_registry
        self._time = time_source or LocalTimeSource()

    async def claims(self, header: str, *, method: str, target: str) -> "tuple[Optional[str], dict]":
        """(error, claims): everything that can be checked before the body is read."""
        try:
            raw = base64.b64decode(header.encode("ascii"), altchars=b"-_", validate=True)
            token = json.loads(raw)
            # One encoding only: no duplicate keys, spacing or number variants.
            well_formed = (isinstance(token, dict) and set(token) == _CLAIMS
                           and canonical_bytes(token) == raw
                           and all(isinstance(token[k], str) for k in _CLAIMS - {"iat", "exp"})
                           and all(type(token[k]) is int for k in ("iat", "exp"))
                           and _JTI.fullmatch(token["jti"]) is not None
                           and token["typ"] == REQUEST_TYPE)
        except (ValueError, RecursionError):
            well_formed = False
        if not well_formed:
            return "AGENT_SIGNATURE_MALFORMED", {}
        public_key = self.registry.public_key(token["kid"])
        if public_key is None or not verify_token(token, public_key):
            return "AGENT_SIGNATURE_INVALID", {}
        if token["aud"] != self._audience:
            return "AGENT_SIGNATURE_WRONG_AUDIENCE", {}
        if token["method"] != method or token["target"] != target:
            return "AGENT_SIGNATURE_WRONG_REQUEST", {}
        try:
            now = await self._time.now()
        except TimeTrustError:
            return "AGENT_SIGNATURE_CLOCK_UNTRUSTED", {}
        if not 0 < token["exp"] - token["iat"] <= MAX_LIFETIME_SECONDS:
            return "AGENT_SIGNATURE_LIFETIME", {}
        if token["iat"] > now + CLOCK_SKEW_SECONDS or token["exp"] <= now - CLOCK_SKEW_SECONDS:
            return "AGENT_SIGNATURE_EXPIRED", {}
        return None, token

    async def accept(self, token: dict, body: bytes) -> Resolution:
        """Bind the body and use the signature up."""
        if token["body_sha256"] != "sha256:" + hashlib.sha256(body).hexdigest():
            return Resolution("AGENT_SIGNATURE_WRONG_BODY", None)
        resolution = self.registry.resolve_credential_id(token["kid"])
        if resolution.agent is None:
            return resolution
        # Longer than the signature can be accepted by any clock within skew.
        ttl = MAX_LIFETIME_SECONDS + 4 * CLOCK_SKEW_SECONDS
        if not await self._nonces.consume(f"agent-request:{token['kid']}:{token['jti']}", ttl_seconds=ttl):
            return Resolution("AGENT_SIGNATURE_REPLAYED", None)
        return resolution


class AgentSignatureMiddleware:
    """ASGI middleware. A request without the header passes through unchanged."""

    def __init__(self, app: Any, *, verifier: AgentRequestVerifier) -> None:
        self.app = app
        self.verifier = verifier

    async def __call__(self, scope, receive, send) -> None:
        if scope["type"] != "http":
            return await self.app(scope, receive, send)
        name = HEADER.lower().encode()
        values = [v for k, v in scope["headers"] if k.lower() == name]
        if not values:
            return await self.app(scope, receive, send)
        if len(values) > 1 or any(k.lower() == b"x-api-key" for k, _ in scope["headers"]):
            return await _refuse(send, 401, "AGENT_CREDENTIALS_AMBIGUOUS")
        if len(values[0]) > _MAX_HEADER_BYTES:
            return await _refuse(send, 401, "AGENT_SIGNATURE_MALFORMED")
        error, token = await self.verifier.claims(
            values[0].decode("latin-1"), method=scope["method"], target=_target(scope))
        if error is not None:
            return await _refuse(send, 401, error)

        body, more = b"", True
        while more:
            message = await receive()
            if message["type"] != "http.request":
                return None                                     # the client went away
            body += message.get("body", b"")
            more = message.get("more_body", False)
            if len(body) > MAX_BODY_BYTES:
                return await _refuse(send, 413, "REQUEST_TOO_LARGE")
        resolution = await self.verifier.accept(token, body)
        if resolution.agent is None:
            status = 403 if resolution.error == "AGENT_CREDENTIAL_REVOKED" else 401
            return await _refuse(send, status, resolution.error)

        replayed = False

        async def receive_again():
            nonlocal replayed
            if replayed:
                return await receive()
            replayed = True
            return {"type": "http.request", "body": body, "more_body": False}

        await self.app({**scope, _SCOPE_KEY: (self.verifier.registry, resolution.agent)},
                       receive_again, send)


def _target(scope: Mapping[str, Any]) -> str:
    """Path and query exactly as sent."""
    raw = scope.get("raw_path")
    path = raw.decode("latin-1") if raw else quote(scope["path"])
    query = scope.get("query_string", b"").decode("latin-1")
    return f"{path}?{query}" if query else path


async def _refuse(send, status: int, detail: Optional[str]) -> None:
    payload = json.dumps({"detail": detail}).encode()
    await send({"type": "http.response.start", "status": status, "headers": [
        (b"content-type", b"application/json"), (b"content-length", str(len(payload)).encode())]})
    await send({"type": "http.response.body", "body": payload})


def resolve_caller(registry: AgentCredentialRegistry, scope: Mapping[str, Any], api_key: Any,
                   *, tenant_id: Optional[str] = None) -> Resolution:
    """The registered agent behind a request: the verified signer, or else the
    holder of ``api_key``. ``tenant_id`` is the tenant the route serves; None on
    a route that takes the tenant from the credential."""
    signed = scope.get(_SCOPE_KEY)
    if signed is not None:
        verified_by, agent = signed
        if verified_by is not registry:
            return Resolution("AGENT_CREDENTIAL_UNKNOWN", None)
        if tenant_id is not None and agent.tenant_id != tenant_id:
            return Resolution("AGENT_CREDENTIAL_WRONG_TENANT", None)
        return Resolution(None, agent)
    if tenant_id is None:
        return registry.authenticate(api_key)
    return registry.resolve(api_key, tenant_id=tenant_id)


def install_agent_signatures(app: Any, registry: Optional[AgentCredentialRegistry], *,
                             verifier: Optional[AgentRequestVerifier] = None,
                             env: Optional[Mapping[str, str]] = None) -> None:
    """Accept signed requests on ``app`` for the agents of ``registry``. Called
    wherever routes that authenticate agents are mounted; repeated calls for
    the same registry do nothing.

    ``MCC_REQUIRE_SIGNED_AGENTS=true`` refuses to start while a registered agent
    can still use a bearer key."""
    env = os.environ if env is None else env
    required = (env.get("MCC_REQUIRE_SIGNED_AGENTS") or "").strip().lower()
    if required not in ("", "0", "1", "true", "false"):
        raise AgentCredentialConfigError(f"MCC_REQUIRE_SIGNED_AGENTS={required!r} is not true or false")
    if required in ("1", "true"):
        bearer = registry.active_bearer_credentials() if registry is not None else ["(no registry)"]
        if bearer:
            raise AgentCredentialConfigError(
                f"MCC_REQUIRE_SIGNED_AGENTS is set, but these credentials use a bearer key: {bearer}")
    if registry is None or not registry.has_signing_credentials():
        return
    installed = getattr(app.state, "mcc_agent_signatures", None)
    if installed is registry:
        return
    if installed is not None:
        raise AgentCredentialConfigError("one app cannot verify signatures for two agent registries")
    if verifier is None:
        from .nonce import nonce_registry_from_env
        from .trusted_time import trusted_time_source_from_env
        verifier = AgentRequestVerifier(
            registry=registry, audience=env.get("MCC_AGENT_SIGNATURE_AUDIENCE") or "",
            nonce_registry=nonce_registry_from_env(env),
            time_source=trusted_time_source_from_env(env))
    if verifier.registry is not registry:
        raise AgentCredentialConfigError("the signature verifier uses another agent registry")
    app.add_middleware(AgentSignatureMiddleware, verifier=verifier)
    app.state.mcc_agent_signatures = registry
