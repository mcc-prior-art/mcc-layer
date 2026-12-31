#!/usr/bin/env python3
"""Provision a per-agent credential (V05 remediation, part 2).

Generates a random agent key, adds its SHA-256 hash to the gateway's agent
credential registry (``MCC_AGENT_CREDENTIALS_CONFIG``), and prints the RAW key
once. Give the raw key to that agent only (it sends it as ``X-API-Key``). The
gateway stores only the hash.

    python scripts/generate_agent_credential.py --config secrets/agents.json \\
        --tenant-id pilot --principal-id agent/payments-bot

Rotation: run again for the same principal (a principal may hold several
active credentials), deploy the new key to the agent, then revoke the old
one:

    python scripts/generate_agent_credential.py --config secrets/agents.json \\
        --revoke <credential_id>

Signing agent (no bearer key exists): the agent creates its own key and hands
over only the public half:

    python scripts/generate_signing_key.py agent.pem          # on the agent's host
    python scripts/generate_agent_credential.py --config secrets/agents.json \\
        --tenant-id pilot --principal-id agent/payments-bot --public-key <base64>

Operators (MCC_OPERATOR_CREDENTIALS_CONFIG) always sign and have a file of their
own; add --operator to register one. --revoke works on either file.

The services read the registry at startup, so a new credential needs a restart.
A revocation does not if they share Redis: run --revoke with their
MCC_REVOCATION_BACKEND=redis and MCC_REDIS_URL set.
"""
from __future__ import annotations

import argparse
import asyncio
import json
import os
import secrets
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from gateway.agent_identity import AgentCredentialRegistry, hash_agent_key  # noqa: E402


def _check(config: dict) -> list:
    """The entries of a valid registry of agents or of operators."""
    if not isinstance(config, dict) or list(config) not in (["agents"], ["operators"]):
        raise ValueError('expected {"agents": [...]} or {"operators": [...]}')
    entries, = config.values()
    AgentCredentialRegistry.from_config({"agents": entries})
    return entries


def _load(path: Path, section: str) -> dict:
    if not path.exists():
        return {section: []}
    config = json.loads(path.read_text(encoding="utf-8"))
    _check(config)                                       # refuse to edit an invalid file
    return config


def _write(path: Path, config: dict) -> None:
    _check(config)                                       # never write an invalid registry
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(json.dumps(config, indent=2) + "\n", encoding="utf-8")
    os.chmod(tmp, 0o600)
    tmp.replace(path)


def _revoke_online(credential_id: str) -> int:
    """Tell the running services, if they share a list this process can reach."""
    from mcc_core.agent_signature import agent_revocations_from_env
    if (os.environ.get("MCC_REVOCATION_BACKEND") or "").strip().lower() != "redis":
        print(f"{credential_id} is marked revoked in the file. Running services still accept it: "
              "restart them, or revoke it through the gateway "
              f"(POST /agents/credentials/{credential_id}/revoke), or run this with their "
              "MCC_REVOCATION_BACKEND=redis, MCC_REDIS_URL and MCC_REDIS_NAMESPACE/MCC_ENV")
        return 0
    if not asyncio.run(agent_revocations_from_env().revoke(credential_id)):
        print(f"{credential_id} is marked revoked in the file, but the revocation list could not be "
              "written: RUNNING SERVICES STILL ACCEPT IT", file=sys.stderr)
        return 3
    print(f"revoked {credential_id}, effective now for services sharing this Redis namespace")
    return 0


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--config", required=True, help="path of the agent credential registry JSON")
    ap.add_argument("--tenant-id", help="the gateway's MCC_GATEWAY_TENANT_ID")
    ap.add_argument("--principal-id", help="the agent's identity (must equal its actor / mandate subject)")
    ap.add_argument("--credential-id", help="optional stable id (default: generated)")
    ap.add_argument("--public-key", metavar="BASE64",
                    help="register an agent that signs its requests with this Ed25519 key")
    ap.add_argument("--operator", action="store_true", help="register an operator, not an agent")
    ap.add_argument("--revoke", metavar="CREDENTIAL_ID", help="mark an existing credential revoked")
    args = ap.parse_args(argv)

    path = Path(args.config)
    config = _load(path, "operators" if args.operator else "agents")
    entries = _check(config)
    if args.revoke:
        hits = [e for e in entries if e["credential_id"] == args.revoke]
        if not hits:
            print(f"no credential {args.revoke!r} in {path}", file=sys.stderr)
            return 2
        hits[0]["status"] = "revoked"
        _write(path, config)
        return _revoke_online(args.revoke)
    if not args.tenant_id or not args.principal_id:
        ap.error("--tenant-id and --principal-id are required to provision a credential")
    if args.operator != ("operators" in config):
        ap.error(f"{path} is a registry of {next(iter(config))}")
    if args.operator and not args.public_key:
        ap.error("an operator signs its requests: --public-key is required")
    raw_key = None if args.public_key else secrets.token_urlsafe(32)
    proof = {"public_key": args.public_key} if args.public_key else {"key_sha256": hash_agent_key(raw_key)}
    credential_id = args.credential_id or f"cred-{secrets.token_hex(6)}"
    entries.append({
        "credential_id": credential_id, "tenant_id": args.tenant_id,
        "principal_id": args.principal_id, **proof, "status": "active",
    })
    _write(path, config)
    print(f"credential_id={credential_id}")
    print(f"tenant_id={args.tenant_id}")
    print(f"principal_id={args.principal_id}")
    if raw_key is not None:
        print(f"agent key (shown ONCE; give it to this agent only, as X-API-Key): {raw_key}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
