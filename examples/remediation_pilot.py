"""Offline synthetic remediation. Run with PYTHONPATH=src python -m examples.remediation_pilot."""

import asyncio
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

from mcc_core import AuditLog, AuthorityModel, DecisionEngine, ExecutionGate, SigningKey, Verdict
from mcc_core.nonce import InMemoryNonceRegistry
from mcc_core.signing import hash_document, public_key_from_b64

REPORT = {"finding": "demo-01", "asset": "lab-01", "condition": "audit_off"}
ACTION = "enable_audit"
AUDIENCE = "demo-memory-only"
AGENTS = ("agent/demo-a", "agent/demo-b")
POLICY = {
    "mandates": {name: [{"authority": "lab.audit"}] for name in AGENTS},
    "policies": [{"action": ACTION, "requires": "lab.audit", "on_mandate": "ALLOW",
                  "on_violation": "DENY", "without_mandate": "DENY"}],
    "default": "DENY",
}
SCOPE = hash_document({"policy": POLICY, "fixture": REPORT})


def proposal(report):
    # External data never specifies an executable command or a principal.
    return {"asset": report["asset"], "report_digest": hash_document(report)}


def signer():
    """One local issuer per demo. Principal labels come from the test driver."""
    key = SigningKey.generate("lab")
    engine = DecisionEngine(signing_key=key, issuer="lab", audience=AUDIENCE,
                            policy_id="demo-v1", policy_hash=SCOPE)
    model = AuthorityModel.from_config(POLICY)
    print(key.public_key_b64(), flush=True)
    for line in sys.stdin:
        actor, action, report = json.loads(line)
        decision = model.evaluate(identity=actor, action=action)
        token = None
        if report == REPORT and action == ACTION and decision.verdict == Verdict.ALLOW:
            token = engine.issue_token(verdict=decision.verdict, subject=actor,
                                       action=action, payload=proposal(report))
        print(json.dumps(token), flush=True)


class Lab:
    """Single event loop, one mock resource. No network or system actuator."""

    def __init__(self, public_key, audit):
        self.audit = audit
        self.gate = ExecutionGate(trusted_keys={"lab": public_key}, audience=AUDIENCE,
                                  policy_hash=SCOPE, nonce_registry=InMemoryNonceRegistry())
        self.audit_enabled = False
        self.changes = 0

    async def apply(self, actor, token, report):
        payload = proposal(report)
        check = await self.gate.verify(token, action=ACTION, payload=payload)
        reason = check.reason.split(":")[0]
        if check.allowed:
            if token.get("sub") != actor or actor not in AGENTS or report != REPORT:
                reason = "SCOPE_DENIED"
            elif self.audit_enabled:
                reason = "ALREADY_ENABLED"
        # No await between state check, durable audit and the in-memory change.
        self.audit.append({"actor": actor, "action": ACTION, "payload": payload,
                           "gate": reason, "jti": token.get("jti") if token else None})
        if check.allowed and reason == "VERIFIED":
            self.audit_enabled = True
            self.changes += 1
        return reason


def run(directory, *, report=REPORT):
    path = str(Path(directory) / "audit.jsonl")
    # pytest adds src to its own sys.path only. Bootstrap the child from this checkout.
    root = Path(__file__).resolve().parents[1]
    with subprocess.Popen([sys.executable, "-m", "examples.remediation_pilot", "--issuer"],
                          cwd=root, env={**os.environ, "PYTHONPATH": str(root / "src")},
                          stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True) as proc:
        try:
            public_key = proc.stdout.readline().strip()
            if not public_key:
                raise RuntimeError("Demo issuer exited before providing its public key")
            lab = Lab(public_key_from_b64(public_key), AuditLog(path))

            def request(actor, action=ACTION, report=REPORT):
                print(json.dumps([actor, action, report]), file=proc.stdin, flush=True)
                return json.loads(proc.stdout.readline())

            a, b = AGENTS
            first, second = request(a, report=report), request(b, report=report)
            other = dict(REPORT, asset="lab-02")
            cases = [
                ("no_permission", a, None, REPORT),
                ("unknown_actor", "agent/other", request("agent/other"), REPORT),
                ("wrong_action", a, request(a, "disable_audit"), REPORT),
                ("outside_scope", a, request(a, report=other), other),
                ("changed_asset", a, first, other),
                ("changed_report", a, first, dict(REPORT, finding="demo-02")),
                ("different_actor", b, request(a), REPORT),
                ("approved", a, first, report),
                ("replay", a, first, report),
                ("second_agent", b, second, report),
            ]

            async def simulate():
                return {name: await lab.apply(actor, token, report)
                        for name, actor, token, report in cases}

            results = asyncio.run(simulate())
            return {"results": results, "changes": lab.changes,
                    "audit_valid": AuditLog.verify_chain(path)}
        finally:
            proc.stdin.close()
            proc.wait(timeout=5)


if __name__ == "__main__":
    if sys.argv[1:] == ["--issuer"]:
        signer()
    else:
        with tempfile.TemporaryDirectory() as directory:
            print(json.dumps(run(directory), indent=2))
