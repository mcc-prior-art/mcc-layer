"""What stands between a request and its agent identity: signatures and online
revocation.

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

:class:`AgentAuthMiddleware` verifies the header before the application
sees the request and records the agent for :func:`resolve_caller`. It also
refuses, for bearer and signed requests alike, a credential that was revoked
since the registry file was read. That list is asked on every request and never
cached, so a revocation holds for every request that arrives after it, on every
service that shares the list. If the list cannot be read, the agent is refused. Without the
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
from .mandate import RevocationStatus, revocation_registry_from_env
from .nonce import NonceStoreUnavailable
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
                 time_source: Optional[TrustedTimeSource] = None,
                 request_type: str = REQUEST_TYPE) -> None:
        if not isinstance(audience, str) or not audience.strip():
            raise AgentCredentialConfigError(
                "signing credentials are registered, but MCC_AGENT_SIGNATURE_AUDIENCE is not "
                "set: a request signed for another deployment would be accepted here")
        self.registry = registry
        self._audience = audience
        self._type = request_type
        self._use = request_type.removeprefix("mcc-").split("/")[0]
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
                           and token["typ"] == self._type)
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
            return SIGNATURE_CLOCK_UNTRUSTED, {}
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
        key = f"{self._use}:{token['kid']}:{token['jti']}"
        try:
            consume = getattr(self._nonces, "consume_or_raise", None)
            first = await (consume(key, ttl_seconds=ttl) if consume is not None
                           else self._nonces.consume(key, ttl_seconds=ttl))
        except NonceStoreUnavailable:
            # Refused either way; say why, so an outage is not read as an attack.
            return Resolution(SIGNATURE_STORE_UNAVAILABLE, None)
        if not first:
            return Resolution("AGENT_SIGNATURE_REPLAYED", None)
        return resolution


SIGNATURE_STORE_UNAVAILABLE = "AGENT_SIGNATURE_STORE_UNAVAILABLE"
SIGNATURE_CLOCK_UNTRUSTED = "AGENT_SIGNATURE_CLOCK_UNTRUSTED"


def refusal_status(error: str) -> int:
    """HTTP status for a refused signed request: 503 when the service could not
    check it (the one-time-id store or the shared clock did not answer; retry
    later -- the signature itself may be fine), 403 revoked, 401 otherwise.
    The request is refused in every case."""
    if error in (SIGNATURE_STORE_UNAVAILABLE, SIGNATURE_CLOCK_UNTRUSTED):
        return 503
    return 403 if error == "AGENT_CREDENTIAL_REVOKED" else 401


class AgentAuthMiddleware:
    """ASGI middleware. ``verifier`` is None when no registered agent signs."""

    def __init__(self, app: Any, *, registry: AgentCredentialRegistry, revocations: Any,
                 verifier: Optional[AgentRequestVerifier] = None) -> None:
        self.app = app
        self.registry = registry
        self.revocations = revocations
        self.verifier = verifier

    async def __call__(self, scope, receive, send) -> None:
        if scope["type"] != "http":
            return await self.app(scope, receive, send)
        name = HEADER.lower().encode()
        values = [v for k, v in scope["headers"] if k.lower() == name]
        keys = [v for k, v in scope["headers"] if k.lower() == b"x-api-key"]
        if not values or self.verifier is None:
            for key in keys:
                agent = self.registry.authenticate(key.decode("latin-1")).agent
                if agent is not None and await _revoked(self.revocations, send, agent.credential_id):
                    return None
            return await self.app(scope, receive, send)
        if len(values) > 1 or keys:
            return await _refuse(send, 401, "AGENT_CREDENTIALS_AMBIGUOUS")
        if len(values[0]) > _MAX_HEADER_BYTES:
            return await _refuse(send, 401, "AGENT_SIGNATURE_MALFORMED")
        error, token = await self.verifier.claims(
            values[0].decode("latin-1"), method=scope["method"], target=_target(scope))
        if error is not None:
            return await _refuse(send, refusal_status(error), error)

        body, receive = await _read_body(receive, send)
        if body is None:
            return None
        resolution = await self.verifier.accept(token, body)
        if resolution.agent is None:
            return await _refuse(send, refusal_status(resolution.error), resolution.error)
        if await _revoked(self.revocations, send, resolution.agent.credential_id):
            return None
        await self.app({**scope, _SCOPE_KEY: (self.registry, resolution.agent)},
                       receive, send)


async def _revoked(revocations: Any, send, credential_id: str) -> bool:
    """Whether the request was refused because of the online revocation list."""
    status = await revocations.check(credential_id)
    if status == RevocationStatus.ACTIVE:
        return False
    if status == RevocationStatus.REVOKED:
        await _refuse(send, 403, "AGENT_CREDENTIAL_REVOKED")
    else:
        await _refuse(send, 503, "AGENT_REVOCATION_UNAVAILABLE")
    return True


async def _read_body(receive, send) -> "tuple[Optional[bytes], Any]":
    """(body, a ``receive`` that delivers it again); body None if there is none
    to continue with."""
    body, more = b"", True
    while more:
        message = await receive()
        if message["type"] != "http.request":
            return None, receive                                # the client went away
        body += message.get("body", b"")
        more = message.get("more_body", False)
        if len(body) > MAX_BODY_BYTES:
            await _refuse(send, 413, "REQUEST_TOO_LARGE")
            return None, receive
    replayed = False

    async def receive_again():
        nonlocal replayed
        if replayed:
            return await receive()
        replayed = True
        return {"type": "http.request", "body": body, "more_body": False}
    return body, receive_again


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


def install_agent_auth(app: Any, registry: Optional[AgentCredentialRegistry], *,
                       env: Optional[Mapping[str, str]] = None) -> None:
    """Check signatures and online revocation on ``app`` for the agents of
    ``registry``. Called wherever routes that authenticate agents are mounted;
    repeated calls for the same registry do nothing.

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
    if registry is None or not len(registry):
        return
    installed = getattr(app.state, "mcc_agent_registries", [])
    if any(known is registry for known in installed):
        return
    if installed and any(r.has_signing_credentials() for r in (registry, *installed)):
        raise AgentCredentialConfigError(
            "an app whose agents sign their requests cannot serve two agent registries")
    verifier = None
    if registry.has_signing_credentials():
        from .nonce import nonce_registry_from_env
        from .trusted_time import trusted_time_source_from_env
        verifier = AgentRequestVerifier(
            registry=registry, audience=env.get("MCC_AGENT_SIGNATURE_AUDIENCE") or "",
            nonce_registry=nonce_registry_from_env(env),
            time_source=trusted_time_source_from_env(env))
    revocations = getattr(app.state, "mcc_agent_revocations", None) or agent_revocations_from_env(env)
    app.add_middleware(AgentAuthMiddleware, registry=registry, revocations=revocations, verifier=verifier)
    app.state.mcc_agent_registries = [*installed, registry]
    app.state.mcc_agent_revocations = revocations       # one list, also for the operator route


def agent_revocations_from_env(env: Optional[Mapping[str, str]] = None) -> Any:
    """The list of agent credentials revoked online. Same backend settings as
    mandate revocation (``MCC_REVOCATION_BACKEND``), under its own key."""
    return revocation_registry_from_env(env, name="revoked-agents")
