"""Provision agents that sign their requests.

``gateway.agent_provisioning`` with an Ed25519 key pair per agent instead of a
bearer key, and the same arguments. Runs only in the one-shot
``agent-credentials-init`` container. The private key goes into the agent's own
volume and nowhere else; the gateway and the quorum get the public half.
"""
from __future__ import annotations

import base64
import sys

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    NoEncryption,
    PrivateFormat,
    PublicFormat,
    load_pem_private_key,
)

from gateway.agent_provisioning import main


def generate() -> str:
    """A new signing key, as unpadded PEM text."""
    return Ed25519PrivateKey.generate().private_bytes(
        Encoding.PEM, PrivateFormat.PKCS8, NoEncryption()).decode("ascii").strip()


def public_key(signing_key: str) -> str:
    """Its public half as the agent registry wants it."""
    try:
        key = load_pem_private_key(signing_key.encode("ascii"), password=None)
    except (TypeError, ValueError):
        key = None
    if not isinstance(key, Ed25519PrivateKey):
        raise ValueError("signing_key must be an unencrypted Ed25519 PEM key")
    return base64.b64encode(key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)).decode("ascii")


if __name__ == "__main__":
    sys.exit(main(signing_keys=sys.modules[__name__]))
