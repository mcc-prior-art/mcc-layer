#!/usr/bin/env python3
"""In-process governed stack for the VoltAgent integration tests.

Stands up, on fixed loopback ports, the REAL MCC governance path plus the two
independent MCC-side roles the VoltAgent integration runs against:

    gateway  (:GW)   real Gateway (/evaluate) + governed execute routes
                     (mandate/approval/consensus) + receipt-verifying executor,
                     with consensus enabled (evaluator trust config).
    quorum   (:Q)    independent N-of-M evaluator quorum (holds evaluator keys).
    notify   (:N)    mock external notification service (the governed target).

The VoltAgent TypeScript tests talk ONLY to the gateway + quorum over HTTP; the
mock notification service is reachable by the governed executor, never by the
agent. Nothing governance-related is stubbed or bypassed.

Prints ``MCC_TESTSERVER_READY <json>`` once all three are serving, then blocks
until terminated. Ports come from the environment (defaults below).
"""

from __future__ import annotations

import json
import os
import signal
import sys
import tempfile
import threading
from pathlib import Path
from typing import Optional

from fastapi import Depends, FastAPI, Header, HTTPException, Request

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "src"))

from mcc_core import AuditLog  # noqa: E402

import gateway.app as gwmod  # noqa: E402
from gateway.governance_api import (  # noqa: E402
    build_governance_service,
    mount_approval_routes,
    mount_consensus_routes,
    enforce_evaluate_identity,
    evaluate_caller_dep,
    mount_mandate_routes,
)

import pilot_notify.service as notify_service  # noqa: E402
from pilot_notify import receipt_verifying_upstream, reset_receipts  # noqa: E402

from examples._demo_server import DemoServer  # noqa: E402

from integrations.voltagent.mcc_side.evaluator_quorum import (  # noqa: E402
    QuorumSettings,
    build_quorum_app,
    load_evaluator_keys,
)
from integrations.voltagent.mcc_side.generate_config import generate  # noqa: E402

API_KEY = os.environ.get("MCC_GATEWAY_API_KEY", "demo-key")
OPERATOR_KEY = os.environ.get("MCC_GATEWAY_OPERATOR_API_KEY", "op-key")

# V05 (part 2) + F1: per-agent identity. API_KEY stays the tenant's SHARED
# key (read-only /verify; /evaluate only for non-agent identities). On the
# identity routes (/mandates/execute, /approvals, /approvals/{id}/execute,
# /consensus/*) and for /evaluate as an agent, each principal presents its
# OWN registered credential, agent_key(principal) -- mirrored by agentKey()
# in integrations/voltagent/tests/_config.ts.
TENANT_ID = "pilot"
AGENT_PRINCIPALS = ("agent/notify-bot", "agent/unknown", "agent/axflow-clinic")

# The same principals can also sign their requests, with the credential files
# the provisioner writes in the Docker pilots, one directory per agent
# (credentialFile() in tests/_config.ts).
AGENT_DIR = Path(os.environ.get("MCC_TEST_AGENT_DIR") or tempfile.mkdtemp(prefix="voltagent-agents-"))
# They talk to one evaluator per key, as in the composes; the bearer agents to one
# quorum that holds all keys.
GATEWAY_AUDIENCE, EVALUATOR_AUDIENCE = "test-gateway", "test-evaluator-"


def agent_key(principal_id: str) -> str:
    return f"{API_KEY}::agent::{principal_id}"


def _write_registry(path: Path) -> str:
    from gateway.agent_identity import hash_agent_key
    from gateway.agent_provisioning import provision
    from deploy.pilot import provision_credentials
    provision(registry_path=str(path), tenant_id=TENANT_ID, signing_keys=provision_credentials, agents=[
        (p, str(AGENT_DIR / p.split("/")[1])) for p in AGENT_PRINCIPALS])
    config = json.loads(path.read_text())
    config["agents"] += [
        {"credential_id": f"cred-{p}", "tenant_id": TENANT_ID, "principal_id": p,
         "key_sha256": hash_agent_key(agent_key(p)), "status": "active"}
        for p in AGENT_PRINCIPALS]
    path.unlink()                                        # the provisioner made it read-only
    path.write_text(json.dumps(config))
    return str(path)


def _build_gateway_app(gw: "gwmod.Gateway", service, registry) -> FastAPI:
    from mcc_core.agent_signature import resolve_caller
    app = FastAPI(title="MCC Gateway (voltagent test)")

    def require_api_key(request: Request, x_api_key: Optional[str] = Header(default=None)) -> str:
        # The shared tenant key, or any registered agent credential of this tenant.
        if x_api_key != API_KEY and resolve_caller(
                registry, request.scope, x_api_key, tenant_id=TENANT_ID).agent is None:
            raise HTTPException(status_code=401, detail="INVALID_API_KEY")
        return "agent"

    # F1: the SAME /evaluate identity binding as gateway/app.py.
    evaluate_caller = evaluate_caller_dep(API_KEY, TENANT_ID, registry)

    @app.post("/evaluate", response_model=gwmod.EvaluateResponse)
    def evaluate(req: gwmod.EvaluateRequest, caller=Depends(evaluate_caller)):
        enforce_evaluate_identity(caller, identity=req.identity, actor_id=req.actor_id,
                                  mode=service.agent_identity_mode, agent_credentials=registry)
        return gw.evaluate(req)

    @app.get("/health")
    def health():
        return {"status": "ok", "policy_hash": gw.policy_hash}

    @app.get("/ready")
    def ready():
        return {"ready": True}

    @app.get("/verify")
    def verify(_=Depends(require_api_key)):
        return {"valid": AuditLog.verify_chain(gw.audit.path)}

    mount_mandate_routes(app, service, api_key=API_KEY, operator_key=OPERATOR_KEY,
                     tenant_id=TENANT_ID, agent_credentials=registry)
    mount_approval_routes(app, service, api_key=API_KEY, operator_key=OPERATOR_KEY,
                     tenant_id=TENANT_ID, agent_credentials=registry)
    mount_consensus_routes(app, service, api_key=API_KEY, operator_key=OPERATOR_KEY,
                     tenant_id=TENANT_ID, agent_credentials=registry)
    return app


def main() -> int:
    gw_port = int(os.environ.get("MCC_GATEWAY_PORT", "8801"))
    q_port = int(os.environ.get("MCC_QUORUM_PORT", "8802"))
    n_port = int(os.environ.get("MCC_NOTIFY_PORT", "8803"))
    threshold = int(os.environ.get("MCC_CONSENSUS_THRESHOLD", "3"))

    reset_receipts()

    # 1. Evaluator keyset (private pems + public consensus trust config).
    workdir = Path(tempfile.mkdtemp(prefix="voltagent-testsrv-"))
    keys_dir = workdir / "keys"
    trust_path = generate(keys_dir, evaluators=threshold, force=True)

    # 2. Real gateway with an isolated audit chain + consensus + receipt-verify.
    gw = gwmod.Gateway()
    gw.audit = AuditLog(str(workdir / "audit.jsonl"))
    notify_base = f"http://127.0.0.1:{n_port}"
    env = {"MCC_CONSENSUS_TRUST_CONFIG": str(trust_path),
           "MCC_CONSENSUS_THRESHOLD": str(threshold)}
    service = build_governance_service(
        engine=gw.engine, signing_key=gw.signing_key, audit=gw.audit,
        policy_hash=gw.policy_hash, token_audience=gwmod.settings.token_audience,
        env=env, upstream=receipt_verifying_upstream(notify_base))
    from gateway.agent_identity import AgentCredentialRegistry
    creds_path = _write_registry(workdir / "agent_credentials.json")
    os.environ["MCC_AGENT_SIGNATURE_AUDIENCE"] = GATEWAY_AUDIENCE
    gateway_app = _build_gateway_app(gw, service, AgentCredentialRegistry.from_file(creds_path))

    # 3. Independent evaluator quorum (holds the private keys).
    # F1: the quorum votes only for an individually authenticated agent, so it
    # reads the SAME credential registry as the gateway.
    def quorum_app(keys, name):
        return build_quorum_app(keys, QuorumSettings({
            "MCC_QUORUM_GATEWAY_URL": f"http://127.0.0.1:{gw_port}",
            "MCC_GATEWAY_API_KEY": API_KEY,
            "MCC_GATEWAY_TENANT_ID": TENANT_ID,
            "MCC_AGENT_SIGNATURE_AUDIENCE": f"{EVALUATOR_AUDIENCE}{name}",
            "MCC_AGENT_CREDENTIALS_CONFIG": creds_path}))
    keys = load_evaluator_keys(str(keys_dir))
    evaluator_ports = [int(p) for p in os.environ.get("MCC_EVALUATOR_PORTS", "").split(",") if p]

    servers = [
        DemoServer(notify_service.app, n_port),
        DemoServer(gateway_app, gw_port),
        DemoServer(quorum_app(keys, "all"), q_port),
        *(DemoServer(quorum_app([key], n), port)
          for n, (key, port) in enumerate(zip(keys, evaluator_ports), 1)),
    ]
    for s in servers:
        s.start()

    info = {"gateway": f"http://127.0.0.1:{gw_port}", "quorum": f"http://127.0.0.1:{q_port}",
            "notify": notify_base, "api_key": API_KEY, "operator_key": OPERATOR_KEY,
            "policy_hash": gw.policy_hash, "threshold": threshold}
    print("MCC_TESTSERVER_READY " + json.dumps(info), flush=True)

    stop = threading.Event()
    signal.signal(signal.SIGTERM, lambda *_: stop.set())
    signal.signal(signal.SIGINT, lambda *_: stop.set())
    try:
        stop.wait()
    finally:
        for s in servers:
            s.stop()
    return 0


if __name__ == "__main__":
    sys.exit(main())
