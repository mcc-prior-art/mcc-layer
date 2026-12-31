"""Sign requests with the agent's own Ed25519 key instead of sending a secret.

The SDK builds the statement; the key stays wherever ``sign`` keeps it: in this
process, or behind a sidecar, TPM or KMS that never hands it out::

    signer = RequestSigner.from_pem_file("agent.pem", credential_id="cred-1",
                                         audience="gateway-prod")
    client = MCCClient(url, request_signer=signer)

The server needs the public key in its agent registry (docs/AGENT_IDENTITY.md).
A signature states who is asking. It grants nothing.
"""

from __future__ import annotations

import base64
import hashlib
import json
import secrets
import time
from typing import Any, Callable, Dict

SIGNATURE_HEADER = "MCC-Agent-Signature"


def _canonical(claims: Dict[str, Any]) -> bytes:
    return json.dumps(claims, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode()


class RequestSigner:
    """``sign`` maps bytes to a raw 64-byte Ed25519 signature."""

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
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        from cryptography.hazmat.primitives.serialization import load_pem_private_key
        with open(path, "rb") as fh:
            key = load_pem_private_key(fh.read(), password=None)
        if not isinstance(key, Ed25519PrivateKey):
            raise ValueError("the agent key must be Ed25519")
        return cls(credential_id=credential_id, audience=audience, sign=key.sign,
                   lifetime_seconds=lifetime_seconds)

    def headers(self, method: str, target: str, body: bytes) -> Dict[str, str]:
        """Headers for exactly this request: ``target`` is the path and query as
        sent, ``body`` the bytes as sent. A retry needs new ones."""
        now = int(time.time())
        claims: Dict[str, Any] = {
            "typ": "mcc-agent-request/1", "kid": self._credential_id, "aud": self._audience,
            "method": method, "target": target,
            "body_sha256": "sha256:" + hashlib.sha256(body).hexdigest(),
            "iat": now, "exp": now + self._lifetime, "jti": secrets.token_urlsafe(24),
        }
        claims["sig"] = base64.b64encode(self._sign(_canonical(claims))).decode("ascii")
        return {SIGNATURE_HEADER: base64.urlsafe_b64encode(_canonical(claims)).decode("ascii")}

    def sign_httpx(self, request: Any) -> Any:
        """Sign an ``httpx.Request`` that is ready to send."""
        request.headers.update(self.headers(
            request.method, request.url.raw_path.decode("ascii"), request.content))
        return request


__all__ = ["RequestSigner", "SIGNATURE_HEADER"]
