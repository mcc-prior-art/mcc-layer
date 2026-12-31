#!/usr/bin/env python3
"""End-to-end transaction-governance demo.

Drives real payments over HTTP through the MCC gateway (``POST
/mandates/execute`` → EnforcementCoordinator → upstream) and proves:

* a payment executes once and reaches the upstream;
* a duplicate idempotency key never executes again;
* individually valid payments cannot bypass the cumulative velocity ceiling.

Run:  python examples/transaction_governance_demo.py   (exits non-zero on any miss)
"""

from __future__ import annotations

import json
import os
import secrets
import shutil
import sys
import tempfile
from pathlib import Path

import httpx
from fastapi import FastAPI, Request

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "src"))

from examples._demo_server import DemoServers, free_port  # noqa: E402

from mcc_core import SigningKey, issue_mandate  # noqa: E402
from mcc_core.agent_identity import hash_agent_key  # noqa: E402

# Ephemeral ports (never hardcoded). The upstream port is resolved before the
# gateway import below, because it is baked into MCC_UPSTREAM_BASE.
GATEWAY_PORT, UPSTREAM_PORT = free_port(), free_port()
NOT_BEFORE, NOT_AFTER = 1, 4_000_000_000
AGENT, BENEFICIARY = "agent/payments-bot", "ben-1"

ISSUER = SigningKey.generate("iss-demo")
PAYMENTS_BOT_KEY = secrets.token_urlsafe(24)      # payments-bot's OWN credential
_dir = tempfile.mkdtemp(prefix="mcc-gov-")


def _write(name: str, doc: dict) -> str:
    path = os.path.join(_dir, name)
    Path(path).write_text(json.dumps(doc), encoding="utf-8")
    return path


os.environ.update({
    "MCC_ENV": "pilot",
    "MCC_GATEWAY_MODE": "inline",
    "MCC_UPSTREAM_BASE": f"http://127.0.0.1:{UPSTREAM_PORT}",
    "MCC_GATEWAY_API_KEY": "tenant-key",
    "MCC_GATEWAY_OPERATOR_API_KEY": "op-key",
    "MCC_GATEWAY_AUDIT_LOG_PATH": os.path.join(_dir, "audit.jsonl"),
    "MCC_TRUST_CONFIG": _write("trust.json", {"issuers": [
        {"issuer_id": "axlogiq-demo", "enabled": True,
         "keys": [{"kid": ISSUER.kid, "public_key_b64": ISSUER.public_key_b64()}]}]}),
    "MCC_AGENT_CREDENTIALS_CONFIG": _write("agents.json", {"agents": [
        {"credential_id": "demo-payments-bot", "tenant_id": "pilot", "principal_id": AGENT,
         "key_sha256": hash_agent_key(PAYMENTS_BOT_KEY), "status": "active"}]}),
})

import gateway.app as gw  # noqa: E402  (imports AFTER env is set)

upstream = FastAPI()
SEEN: list[dict] = []


@upstream.api_route("/{path:path}", methods=["GET", "POST", "DELETE"])
async def echo(request: Request, path: str):
    try:
        body = await request.json()
    except Exception:
        body = {}
    SEEN.append({"path": f"/{path}", "body": body})
    return {"upstream_reached": True}


def main() -> int:
    servers = DemoServers()
    try:
        return _run(servers)
    finally:
        # Deterministic teardown: stop + join every embedded server before the
        # interpreter exits, on success and on exception alike.
        try:
            servers.stop_all()
        finally:
            shutil.rmtree(_dir, ignore_errors=True)


def _run(servers: DemoServers) -> int:
    # DemoServers.start() blocks until each server is ready (server.started).
    servers.start(upstream, UPSTREAM_PORT)
    servers.start(gw.app, GATEWAY_PORT)

    mandate = issue_mandate(
        ISSUER, issuer="axlogiq-demo", subject=AGENT, action_scope=["send_payment"],
        resource_scope=[BENEFICIARY], constraints={"max_amount": 5000},
        not_before=NOT_BEFORE, not_after=NOT_AFTER, tenant_id="pilot",
        policy_hash=gw.gateway.policy_hash)

    def pay(idem: str, amount: int) -> dict:
        r = httpx.post(
            f"http://127.0.0.1:{GATEWAY_PORT}/mandates/execute",
            headers={"x-api-key": PAYMENTS_BOT_KEY},
            json={"mandate": mandate, "actor": AGENT, "action": "send_payment",
                  "resource": BENEFICIARY, "transaction_id": f"txn-{idem}", "idempotency_key": idem,
                  "context": {"source": "acct-1", "beneficiary_id": BENEFICIARY,
                              "amount": amount, "currency": "USD"}},
            timeout=5.0)
        r.raise_for_status()
        return r.json()

    # label, idempotency key, must execute, why
    cases = [
        ("op-1 $4000 (first payment)", "op-1", True, "executes"),
        ("op-1 $4000 REPLAYED (same idempotency key)", "op-1", False, "idempotency dedup"),
        ("op-2 $4000 (cumulative 8000)", "op-2", True, "within ceiling"),
        ("op-3 $4000 (cumulative 12000 > 10000)", "op-3", False, "velocity ceiling"),
    ]
    # A blocked case must be blocked for ITS reason, not for an unrelated one.
    expected_reason = {"idempotency dedup": "already executed", "velocity ceiling": "velocity"}

    print("\n=== Transaction governance through the MCC gateway ===\n")
    failures = []
    for label, idem, expect_exec, why in cases:
        before = len(SEEN)
        out = pay(idem, 4000)
        executed = out["status"] == "EXECUTED"
        reached = len(SEEN) - before
        mark = "→ EXECUTED (upstream reached)" if executed else "✗ BLOCKED before upstream"
        print(f"[{out['status']}] {label}\n        {mark}  [{why}]  {out['reason']}")
        if executed != expect_exec or reached != (1 if expect_exec else 0):
            failures.append(f"{label}: status {out['status']}, upstream calls {reached}")
        needle = expected_reason.get(why)
        if needle and needle not in out["reason"].lower():
            failures.append(f"{label}: blocked for another reason: {out['reason']}")

    print(f"\nUpstream actually executed {len(SEEN)} payment(s).")
    if [s["body"].get("amount") for s in SEEN] != [4000, 4000]:
        failures.append(f"expected exactly two $4000 payments at upstream, saw {SEEN}")

    if failures:
        print("\nGOVERNANCE SMOKE FAILED:")
        for f in failures:
            print("  -", f)
        return 1
    print("\nGOVERNANCE SMOKE PASSED: once-only execution + cumulative ceiling held end-to-end.\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
