"""Sign requests with the agent's own Ed25519 key instead of sending a secret.

The SDK builds the statement; the key stays wherever ``sign`` keeps it: in this
process, or behind a sidecar, TPM or KMS that never hands it out::

    signer = RequestSigner.from_pem_file("agent.pem", credential_id="cred-1",
                                         audience="gateway-prod")
    client = MCCClient(url, request_signer=signer)

A provisioned credential file holds both the key and its id::

    signer = RequestSigner.from_credential_file("credential.json", audience="gateway-prod")

An operator signs with :class:`OperatorRequestSigner`. The server accepts neither
kind of signature as the other.

The server needs the public key in its registry (docs/AGENT_IDENTITY.md).
A signature states who is asking. It grants nothing.
"""

from __future__ import annotations

import base64
import hashlib
import json
import secrets
import time
from typing import Any, Callable, Dict, Optional

SIGNATURE_HEADER = "MCC-Agent-Signature"
OPERATOR_SIGNATURE_HEADER = "MCC-Operator-Signature"
_FILE_FIELDS = {"tenant_id", "principal_id", "credential_id", "signing_key"}


def _canonical(claims: Dict[str, Any]) -> bytes:
    return json.dumps(claims, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode()


class RequestSigner:
    """``sign`` maps bytes to a raw 64-byte Ed25519 signature."""

    _type = "mcc-agent-request/1"
    _header = SIGNATURE_HEADER

    #: Who the credential file says this is; None if there was no file.
    principal_id: Optional[str] = None

    def __init__(self, *, credential_id: str, audience: str, sign: Callable[[bytes], bytes],
                 lifetime_seconds: int = 30) -> None:
        if not credential_id or not audience:
            raise ValueError("credential_id and audience are required")
        if not 0 < lifetime_seconds <= 60:
            raise ValueError("lifetime_seconds must be between 1 and 60")
        self._credential_id = credential_id
        self._audience = audience
        self._sign = sign
        self._lifetime = lifetime_seconds

    @classmethod
    def from_pem_file(cls, path: str, *, credential_id: str, audience: str,
                      lifetime_seconds: int = 30) -> "RequestSigner":
        """Keep the key in this process. Needs the ``cryptography`` package."""
        with open(path, "rb") as fh:
            return cls._from_pem(fh.read(), credential_id=credential_id, audience=audience,
                                 lifetime_seconds=lifetime_seconds)

    @classmethod
    def from_credential_file(cls, path: str, *, audience: str,
                             lifetime_seconds: int = 30) -> "RequestSigner":
        """The one credential this process was provisioned with. Refuses a file
        with any other content, a bearer key included."""
        with open(path, "r", encoding="utf-8") as fh:
            doc = json.load(fh)
        if not isinstance(doc, dict) or set(doc) != _FILE_FIELDS \
                or not all(isinstance(v, str) and v and v == v.strip() for v in doc.values()):
            raise ValueError(f"a signing credential file must contain exactly {sorted(_FILE_FIELDS)}")
        signer = cls._from_pem(doc["signing_key"].encode(), credential_id=doc["credential_id"],
                               audience=audience, lifetime_seconds=lifetime_seconds)
        signer.principal_id = doc["principal_id"]
        return signer

    @classmethod
    def _from_pem(cls, pem: bytes, *, credential_id: str, audience: str,
                  lifetime_seconds: int) -> "RequestSigner":
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        from cryptography.hazmat.primitives.serialization import load_pem_private_key
        key = load_pem_private_key(pem, password=None)
        if not isinstance(key, Ed25519PrivateKey):
            raise ValueError("the signing key must be Ed25519")
        return cls(credential_id=credential_id, audience=audience, sign=key.sign,
                   lifetime_seconds=lifetime_seconds)

    def headers(self, method: str, target: str, body: bytes) -> Dict[str, str]:
        """Headers for exactly this request: ``target`` is the path and query as
        sent, ``body`` the bytes as sent. A retry needs new ones."""
        now = int(time.time())
        claims: Dict[str, Any] = {
            "typ": self._type, "kid": self._credential_id, "aud": self._audience,
            "method": method, "target": target,
            "body_sha256": "sha256:" + hashlib.sha256(body).hexdigest(),
            "iat": now, "exp": now + self._lifetime, "jti": secrets.token_urlsafe(24),
        }
        claims["sig"] = base64.b64encode(self._sign(_canonical(claims))).decode("ascii")
        return {self._header: base64.urlsafe_b64encode(_canonical(claims)).decode("ascii")}

    def sign_httpx(self, request: Any) -> Any:
        """Sign an ``httpx.Request`` that is ready to send."""
        request.headers.update(self.headers(
            request.method, request.url.raw_path.decode("ascii"), request.content))
        return request

    def httpx_client(self, **kwargs: Any) -> Any:
        """An ``httpx.Client`` that signs every request it sends."""
        import httpx
        return httpx.Client(event_hooks={"request": [self.sign_httpx]}, **kwargs)


class OperatorRequestSigner(RequestSigner):
    """Signs approve, deny, review and revoke requests as a registered operator."""

    _type = "mcc-operator-request/1"
    _header = OPERATOR_SIGNATURE_HEADER


__all__ = ["RequestSigner", "OperatorRequestSigner", "SIGNATURE_HEADER", "OPERATOR_SIGNATURE_HEADER"]
