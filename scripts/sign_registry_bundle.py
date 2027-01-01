#!/usr/bin/env python3
"""Sign an agent or operator credential registry as a registry bundle (F2).

Runs on the operator's side, where the provisioning private key is kept. The
services hold only the public key (MCC_REGISTRY_BUNDLE_PUBLIC_KEY).

    # once: the provisioning key pair (private key PEM mode 0600, public key file)
    python scripts/sign_registry_bundle.py keygen --private provisioning.pem \
        --public provisioning.pub

    # every registry change: a higher version than the last one deployed
    python scripts/sign_registry_bundle.py sign --kind agents --version 8 \
        --private provisioning.pem --registry agents.json --out agents.bundle.json

The output replaces the registry file the service reads
(MCC_AGENT_CREDENTIALS_CONFIG / MCC_OPERATOR_CREDENTIALS_CONFIG). Services
refuse a bundle with a lower version than one they have already loaded.
Keys are never printed.
"""
from __future__ import annotations

import argparse
import base64
import json
import os
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from cryptography.hazmat.primitives import serialization  # noqa: E402
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey  # noqa: E402

from mcc_core.registry_bundle import KINDS, sign_bundle  # noqa: E402


def _write_new(path: str, data: bytes, mode: int) -> None:
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode)
    with os.fdopen(fd, "wb") as f:
        f.write(data)


def keygen(args) -> int:
    key = Ed25519PrivateKey.generate()
    _write_new(args.private, key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption()), 0o600)
    raw = key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    _write_new(args.public, (base64.b64encode(raw).decode("ascii") + "\n").encode("ascii"), 0o644)
    print(f"wrote {args.private} (keep it off the services) and {args.public}")
    return 0


def sign(args) -> int:
    key = serialization.load_pem_private_key(Path(args.private).read_bytes(), password=None)
    if not isinstance(key, Ed25519PrivateKey):
        print("the provisioning key must be Ed25519", file=sys.stderr)
        return 2
    registry = json.loads(Path(args.registry).read_text(encoding="utf-8"))
    if not isinstance(registry, dict) or set(registry) != {args.kind}:
        print(f'the registry must be {{"{args.kind}": [...]}}', file=sys.stderr)
        return 2
    bundle = sign_bundle(registry, kind=args.kind, version=args.version,
                         issued_at=args.issued_at or int(time.time()), private_key=key)
    tmp = args.out + ".tmp"
    Path(tmp).write_text(json.dumps(bundle, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    os.replace(tmp, args.out)
    print(f"wrote {args.out}: {args.kind} version {args.version}")
    return 0


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    k = sub.add_parser("keygen")
    k.add_argument("--private", required=True)
    k.add_argument("--public", required=True)
    s = sub.add_parser("sign")
    s.add_argument("--kind", required=True, choices=KINDS)
    s.add_argument("--version", required=True, type=int)
    s.add_argument("--private", required=True)
    s.add_argument("--registry", required=True)
    s.add_argument("--out", required=True)
    s.add_argument("--issued-at", type=int, default=0)
    args = ap.parse_args(argv)
    if args.cmd == "sign" and args.version < 1:
        ap.error("--version must be >= 1")
    return keygen(args) if args.cmd == "keygen" else sign(args)


if __name__ == "__main__":
    raise SystemExit(main())
