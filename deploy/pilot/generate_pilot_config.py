#!/usr/bin/env python3
"""Generate the local pilot keys and trust configs for the Docker Compose pilot.

Writes everything into ``deploy/pilot/secrets/`` (git-ignored):

    gateway_signing.pem        decision-token signing key (gateway)
    approver_signing.pem       approval-mandate issuer key (ESCALATE loop)
    mandate_issuer_signing.pem a mandate issuer key (sign pilot mandates with this)
    evaluator_{1..N}.pem       N independent consensus evaluator keys
    trust.pilot.json           mandate trust set (PUBLIC keys only)
    consensus_trust.json       consensus evaluator trust set (PUBLIC keys only)

Private keys are mode 0600 and never leave ``secrets/``; only PUBLIC keys go into
the JSON trust configs. Nothing here is committed (see deploy/pilot/.gitignore).
The gateway loads these via the paths in deploy/pilot/.env.

Usage:
    python deploy/pilot/generate_pilot_config.py [--evaluators N] [--force]
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
SECRETS = HERE / "secrets"
# Agent-side credential directories (raw keys; never mounted into the gateway).
AGENT_CREDENTIALS = HERE / "agent-credentials"
OPERATOR_CREDENTIALS = HERE / "operator-credentials"
PILOT_AGENT = "agent/payments-bot"
# F1b: a strict gateway refuses the shared tenant key on /evaluate for EVERY
# identity, so each identity the runbook driver evaluates as gets its OWN
# credential (directory name = the principal's last path segment).
PILOT_AGENTS = (PILOT_AGENT, "agent/nobody", "agent/ops-bot")
# F1b: the reference egress agent's own identity at the egress proxy.
EGRESS_AGENT = "agent/egress"
EGRESS_TENANT = "governed-agent-demo"
# Approves, denies and revokes, signing with its own key. One per service,
# because each service has its own tenant.
PILOT_OPERATOR = "operator/pilot"
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(HERE))

from cryptography.hazmat.primitives import serialization  # noqa: E402
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey  # noqa: E402

from mcc_core import SigningKey  # noqa: E402


def _write_key(path: Path, force: bool) -> SigningKey:
    if path.exists() and not force:
        sys.exit(f"refusing to overwrite existing key: {path} (use --force)")
    key = Ed25519PrivateKey.generate()
    pem = key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption())
    if path.exists():
        path.unlink()
    fd = os.open(str(path), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as fh:
        fh.write(pem)
    return SigningKey.from_pem_file(str(path), path.stem)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--evaluators", type=int, default=3)
    ap.add_argument("--force", action="store_true")
    args = ap.parse_args()
    if args.evaluators < 1:
        sys.exit("--evaluators must be >= 1")

    SECRETS.mkdir(parents=True, exist_ok=True)
    os.chmod(SECRETS, 0o700)

    gateway = _write_key(SECRETS / "gateway_signing.pem", args.force)
    approver = _write_key(SECRETS / "approver_signing.pem", args.force)
    mandate_issuer = _write_key(SECRETS / "mandate_issuer_signing.pem", args.force)
    evaluators = [_write_key(SECRETS / f"evaluator_{i + 1}.pem", args.force)
                  for i in range(args.evaluators)]

    # Mandate trust set: PUBLIC key of the pilot mandate issuer.
    trust = {
        "issuers": [
            {
                "issuer_id": "pilot-mandate-issuer",
                "enabled": True,
                "keys": [{"kid": mandate_issuer.kid,
                          "public_key_b64": mandate_issuer.public_key_b64(),
                          "not_after": None}],
            }
        ]
    }
    (SECRETS / "trust.pilot.json").write_text(json.dumps(trust, indent=2), encoding="utf-8")

    # Consensus trust set: PUBLIC keys of the independent evaluators.
    consensus = {
        "issuers": [
            {"issuer_id": f"evaluator-{i + 1}", "enabled": True,
             "keys": [{"kid": e.kid, "public_key_b64": e.public_key_b64(), "not_after": None}]}
            for i, e in enumerate(evaluators)
        ]
    }
    (SECRETS / "consensus_trust.json").write_text(json.dumps(consensus, indent=2), encoding="utf-8")

    # V05/F1: the pilot agent's OWN credential. Identity routes (/mandates/
    # execute, /approvals, /consensus/*) and /evaluate-as-an-agent require a
    # registered per-agent credential, here a key each agent signs its requests
    # with. The gateway gets the registry of public keys
    # (in secrets/, mounted read-only); the private key goes ONLY to the agent's
    # own directory (agent-credentials/, git-ignored, never mounted into the
    # gateway).
    import provision_credentials

    from gateway.agent_provisioning import provision
    provision(registry_path=str(SECRETS / "agent_credentials.json"), tenant_id="pilot",
              agents=[(p, str(AGENT_CREDENTIALS / p.split("/")[-1])) for p in PILOT_AGENTS],
              signing_keys=provision_credentials)
    # F1b: the egress proxy authenticates the reference egress agent as
    # ITSELF (agent/egress); its shared service key asserts no actor. A
    # separate registry for the proxy's tenant.
    provision(registry_path=str(SECRETS / "egress_agent_credentials.json"),
              tenant_id=EGRESS_TENANT, agents=[(EGRESS_AGENT, str(AGENT_CREDENTIALS / "egress"))],
              signing_keys=provision_credentials)
    for registry, tenant, name in (("operator_credentials.json", "pilot", "gateway"),
                                   ("egress_operator_credentials.json", EGRESS_TENANT, "egress")):
        provision(registry_path=str(SECRETS / registry), tenant_id=tenant, section="operators",
                  agents=[(PILOT_OPERATOR, str(OPERATOR_CREDENTIALS / name))],
                  signing_keys=provision_credentials)

    print(f"wrote pilot secrets to {SECRETS} (mode 0600 keys; trust configs hold PUBLIC keys only)")
    print(f"  gateway signing kid:  {gateway.kid}")
    print(f"  approver kid:         {approver.kid}")
    print(f"  mandate issuer kid:   {mandate_issuer.kid}")
    print(f"  evaluator kids:       {[e.kid for e in evaluators]}")
    print(f"  pilot agents:         {list(PILOT_AGENTS)} (credentials in "
          f"{AGENT_CREDENTIALS}/<name>/; registry holds public keys only)")
    print(f"  egress agent:         {EGRESS_AGENT} (credential in {AGENT_CREDENTIALS / 'egress'}; "
          f"egress registry holds its public key only)")
    print(f"  operator:             {PILOT_OPERATOR} (credentials in {OPERATOR_CREDENTIALS}/gateway "
          "and /egress; use them with scripts/signed_request.py)")
    print("\nNext: copy deploy/pilot/.env.example to deploy/pilot/.env, then "
          "`docker compose -f deploy/pilot/docker-compose.yml up --build`.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
