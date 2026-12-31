"""V05 (part 2): per-agent credential provisioning and the agent-side loader.

Trust boundary
--------------
``python -m gateway.agent_provisioning`` runs ONLY inside the trusted
provisioning boundary (a one-shot init container, an operator workstation or
a secrets pipeline), never inside an agent container. For every principal it
writes ONE credential file into that principal's OWN directory (in the Docker
pilots: a named volume mounted read-only into that agent's container and no
other) and writes the gateway's registry with SHA-256 hashes only.

* No process except the provisioner ever sees more than one raw key, and no
  agent container ever receives the provisioning map, another agent's
  credential, the tenant's shared key, or the registry of raw keys.
* Existing credential files are REUSED (persistent volumes survive restarts);
  ``--rotate PRINCIPAL`` replaces one principal's key. The registry is
  rewritten every run, so a rotated key's predecessor stops authenticating as
  soon as the gateway reloads the registry (today: at gateway start).
* Raw keys are never printed or logged; only credential ids are.
* ``--signed`` gives every agent an Ed25519 key to sign its requests with
  (``mcc_core.agent_signature``) instead of a bearer key. The registry then
  holds public keys. An existing bearer credential is replaced by a signing
  one; the way back is refused, because it would quietly weaken the agent.

Agent side
----------
:func:`load_agent_credential` reads the ONE credential file an agent was
given (``MCC_AGENT_CREDENTIAL_FILE``). It fails closed on anything ambiguous:
a missing/unreadable/malformed file, unknown or missing fields, or an empty
value. The agent's principal comes from this file, never from a caller-chosen
setting.
"""
from __future__ import annotations

import argparse
import base64
import json
import os
import re
import secrets
import sys
import tempfile
from dataclasses import dataclass
from typing import Dict, List, Optional, Tuple

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    NoEncryption,
    PrivateFormat,
    PublicFormat,
    load_pem_private_key,
)

from .agent_identity import AgentCredentialRegistry, hash_agent_key

CREDENTIAL_FILE_NAME = "credential.json"
CREDENTIAL_FIELDS = frozenset({"tenant_id", "principal_id", "credential_id", "api_key"})
SIGNING_CREDENTIAL_FIELDS = CREDENTIAL_FIELDS - {"api_key"} | {"signing_key"}


class AgentCredentialFileError(ValueError):
    """The agent credential file is missing, unreadable or ambiguous."""


@dataclass(frozen=True)
class AgentCredential:
    tenant_id: str
    principal_id: str
    credential_id: str
    api_key: str

    def __repr__(self) -> str:  # never render the key
        return (f"AgentCredential(tenant_id={self.tenant_id!r}, principal_id="
                f"{self.principal_id!r}, credential_id={self.credential_id!r}, api_key=<redacted>)")


def _check_fields(doc, fields=CREDENTIAL_FIELDS) -> None:
    if not isinstance(doc, dict) or set(doc) != fields:
        raise AgentCredentialFileError(f"credential file must contain exactly {sorted(fields)}")
    for field in sorted(fields):
        value = doc[field]
        if not isinstance(value, str) or not value or value != value.strip():
            raise AgentCredentialFileError(f"credential field {field!r} must be a non-empty, unpadded string")


def load_agent_credential(path: Optional[str]) -> AgentCredential:
    """Load the ONE credential this agent was provisioned with (fail-closed)."""
    if not path or not str(path).strip():
        raise AgentCredentialFileError("MCC_AGENT_CREDENTIAL_FILE is not set")
    doc = _read_json(path)
    if isinstance(doc, dict) and "signing_key" in doc:
        raise AgentCredentialFileError(
            "this credential signs requests (mcc_client.request_signing); it has no bearer key")
    _check_fields(doc)
    return AgentCredential(doc["tenant_id"], doc["principal_id"], doc["credential_id"], doc["api_key"])


def _read_json(path: str):
    try:
        with open(path, "r", encoding="utf-8") as f:
            return json.load(f)
    except (OSError, ValueError) as exc:
        raise AgentCredentialFileError(f"cannot read agent credential file: {type(exc).__name__}") from None


def agent_credential_from_env(env=None) -> AgentCredential:
    """The agent-side entry point. A provisioning MAP in the agent's
    environment (``MCC_AGENT_API_KEYS``) is refused outright: an agent must
    never be handed other principals' credentials, even to filter them."""
    env = os.environ if env is None else env
    if (env.get("MCC_AGENT_API_KEYS") or "").strip():
        raise AgentCredentialFileError(
            "MCC_AGENT_API_KEYS must never be given to an agent; provision one "
            "credential file per agent (MCC_AGENT_CREDENTIAL_FILE)")
    return load_agent_credential(env.get("MCC_AGENT_CREDENTIAL_FILE"))


# ---------------------------------------------------------------- provisioning

def _public_key(signing_key) -> str:
    """The registry's form of the public half of a PEM signing key."""
    try:
        key = load_pem_private_key(signing_key.encode("ascii"), password=None)
    except (AttributeError, TypeError, ValueError):
        key = None
    if not isinstance(key, Ed25519PrivateKey):
        raise AgentCredentialFileError("signing_key must be an unencrypted Ed25519 PEM key")
    raw = key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    return base64.b64encode(raw).decode("ascii")


def _issue(tenant_id: str, principal: str, *, signed: bool) -> Dict[str, str]:
    slug = _SLUG.sub("-", principal).strip("-") or "agent"
    doc = {"tenant_id": tenant_id, "principal_id": principal,
           "credential_id": f"{slug}-{secrets.token_hex(4)}"}
    if signed:
        doc["signing_key"] = Ed25519PrivateKey.generate().private_bytes(
            Encoding.PEM, PrivateFormat.PKCS8, NoEncryption()).decode("ascii").strip()
    else:
        doc["api_key"] = secrets.token_urlsafe(32)
    return doc


def _signs(path: str) -> bool:
    try:
        return "signing_key" in _read_json(path)
    except (AgentCredentialFileError, TypeError):
        return False


def _reusable(path: str, tenant_id: str, principal: str, *, signed: bool) -> Optional[Dict[str, str]]:
    """The credential already in ``path``, or None if it has to be replaced."""
    doc = _read_json(path)
    has_signing_key = isinstance(doc, dict) and "signing_key" in doc
    _check_fields(doc, SIGNING_CREDENTIAL_FIELDS if has_signing_key else CREDENTIAL_FIELDS)
    if doc["tenant_id"] != tenant_id or doc["principal_id"] != principal:
        raise ValueError(f"existing credential in {os.path.dirname(path)} belongs to another "
                         "principal/tenant; refusing to reuse it")
    return doc if has_signing_key == signed else None

_SLUG = re.compile(r"[^A-Za-z0-9]+")


def _write_private(path: str, data: str, mode: int, owner: Optional[Tuple[int, int]]) -> None:
    directory = os.path.dirname(os.path.abspath(path))
    fd, tmp = tempfile.mkstemp(dir=directory, prefix=".provision.")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        os.chmod(tmp, mode)
        if owner is not None:
            os.chown(tmp, *owner)
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def provision(*, registry_path: str, tenant_id: str, agents: List[Tuple[str, str]],
              rotate: frozenset = frozenset(), owner: Optional[Tuple[int, int]] = None,
              signed: bool = False) -> Dict[str, str]:
    """Ensure each ``(principal_id, directory)`` holds exactly its own
    credential, then write the registry (hashes, or with ``signed`` public
    keys, only). Returns principal -> credential_id (never a key). Fail-closed
    on any ambiguity."""
    if not tenant_id or tenant_id != tenant_id.strip():
        raise ValueError("tenant_id must be a non-empty, unpadded string")
    if not agents:
        raise ValueError("at least one --agent PRINCIPAL=DIR is required")
    principals = [p for p, _ in agents]
    dirs = [os.path.realpath(d) for _, d in agents]
    if len(set(principals)) != len(principals):
        raise ValueError("duplicate principal")
    if len(set(dirs)) != len(dirs):
        raise ValueError("two principals share one credential directory")
    unknown_rotate = set(rotate) - set(principals)
    if unknown_rotate:
        raise ValueError(f"--rotate names an unprovisioned principal: {sorted(unknown_rotate)}")

    entries, issued = [], {}
    for principal, directory in agents:
        if not principal or principal != principal.strip():
            raise ValueError("principal_id must be a non-empty, unpadded string")
        os.makedirs(directory, exist_ok=True)
        os.chmod(directory, 0o700)
        if owner is not None:
            os.chown(directory, *owner)
        path = os.path.join(directory, CREDENTIAL_FILE_NAME)
        credential = None
        if os.path.exists(path):
            if not signed and _signs(path):
                raise ValueError(f"{principal} signs its requests; refusing to go back to a bearer "
                                 "key (run with --signed)")
            if principal not in rotate:
                credential = _reusable(path, tenant_id, principal, signed=signed)
        if credential is None:
            credential = _issue(tenant_id, principal, signed=signed)
            _write_private(path, json.dumps(credential), 0o400, owner)
        proof = ({"public_key": _public_key(credential["signing_key"])} if signed
                 else {"key_sha256": hash_agent_key(credential["api_key"])})
        entries.append({"credential_id": credential["credential_id"], "tenant_id": tenant_id,
                        "principal_id": principal, "status": "active", **proof})
        issued[principal] = credential["credential_id"]

    config = {"agents": entries}
    AgentCredentialRegistry.from_config(config)          # the gateway's own strict validation
    _write_private(registry_path, json.dumps(config, indent=2), 0o444, None)
    return issued


def _parse_agent(spec: str) -> Tuple[str, str]:
    principal, sep, directory = spec.partition("=")
    if not sep or not principal or not directory:
        raise argparse.ArgumentTypeError("expected PRINCIPAL=DIRECTORY")
    return principal, directory


def _parse_owner(spec: str) -> Tuple[int, int]:
    uid, sep, gid = spec.partition(":")
    if not sep:
        raise argparse.ArgumentTypeError("expected UID:GID")
    return int(uid), int(gid)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="Provision per-agent credentials (trusted boundary only).")
    ap.add_argument("--registry", required=True, help="registry (no secrets) for MCC_AGENT_CREDENTIALS_CONFIG")
    ap.add_argument("--tenant-id", required=True)
    ap.add_argument("--agent", action="append", type=_parse_agent, default=[],
                    metavar="PRINCIPAL=DIR", help="one per agent; DIR is that agent's own credential directory")
    ap.add_argument("--rotate", action="append", default=[], metavar="PRINCIPAL")
    ap.add_argument("--owner", type=_parse_owner, help="UID:GID that owns each credential file (the agent's runtime user)")
    ap.add_argument("--signed", action="store_true",
                    help="agents sign their requests with an Ed25519 key instead of sending a bearer key")
    args = ap.parse_args(argv)
    try:
        issued = provision(registry_path=args.registry, tenant_id=args.tenant_id, agents=args.agent,
                           rotate=frozenset(args.rotate), owner=args.owner,
                           signed=args.signed)
    except (ValueError, OSError) as exc:
        print(f"FAILED: agent credential provisioning refused: {exc} (fail-closed)", file=sys.stderr)
        return 1
    for principal, credential_id in issued.items():
        print(f"provisioned {principal}: credential_id={credential_id} (key written to its own directory only)")
    print(f"registry: {len(issued)} agent(s) -> {args.registry} ({'public keys' if args.signed else 'hashes'} only)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
