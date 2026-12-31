"""Provision agents and operators that sign their requests.

``gateway.agent_provisioning`` with an Ed25519 key pair per principal instead of
a bearer key, and the same arguments. In the composes it runs only in the
one-shot ``agent-credentials-init`` container. Evaluators of a consensus get
their keys here too (``--evaluator``, one directory each). Each private key goes into that
principal's own directory and nowhere else; the services get the public half.
"""
from __future__ import annotations

import argparse
import base64
import json
import os
import sys

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    NoEncryption,
    PrivateFormat,
    PublicFormat,
    load_pem_private_key,
)

from gateway.agent_provisioning import _parse_owner, _write_private, main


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


def provision_evaluators(directories, trust_path: str, owner=None) -> None:
    """``evaluator_<n>.pem`` into the n-th directory (kept if it is there), and
    the public halves into the gateway's MCC_CONSENSUS_TRUST_CONFIG."""
    if len({os.path.realpath(d) for d in directories}) != len(directories):
        raise ValueError("two evaluators share one directory")
    issuers = []
    for n, directory in enumerate(directories, 1):
        os.makedirs(directory, exist_ok=True)
        os.chmod(directory, 0o700)
        if owner is not None:
            os.chown(directory, *owner)
        path = os.path.join(directory, f"evaluator_{n}.pem")
        if os.listdir(directory) not in ([], [os.path.basename(path)]):
            raise ValueError(f"{directory} holds something else than the key of evaluator {n}")
        if not os.path.exists(path):
            _write_private(path, generate(), 0o400, owner)
        with open(path, encoding="ascii") as f:
            public = public_key(f.read())
        issuers.append({"issuer_id": f"evaluator-{n}", "enabled": True, "keys": [
            {"kid": f"evaluator_{n}", "public_key_b64": public, "not_after": None}]})
    keys = {i["keys"][0]["public_key_b64"] for i in issuers}
    if len(keys) != len(issuers):
        raise ValueError("two evaluators have the same key: one of them would count twice")
    _write_private(trust_path, json.dumps({"issuers": issuers}, indent=2), 0o444, None)
    print(f"consensus trust: {len(issuers)} evaluator(s) -> {trust_path} (public keys only)")


def run(argv=None) -> int:
    ap = argparse.ArgumentParser(add_help=False, allow_abbrev=False)
    ap.add_argument("--evaluator", action="append", default=[], metavar="DIR")
    ap.add_argument("--consensus-trust")
    ap.add_argument("--evaluator-owner", type=_parse_owner)
    args, rest = ap.parse_known_args(argv)
    if bool(args.evaluator) != bool(args.consensus_trust):
        ap.error("--evaluator and --consensus-trust go together")
    failed = main(rest, signing_keys=sys.modules[__name__])
    if failed or not args.evaluator:
        return failed
    try:
        provision_evaluators(args.evaluator, args.consensus_trust, args.evaluator_owner)
    except (ValueError, OSError) as exc:
        print(f"FAILED: evaluator provisioning refused: {exc} (fail-closed)", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(run())
