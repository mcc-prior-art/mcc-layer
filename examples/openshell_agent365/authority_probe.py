"""Host-only synthetic decision fixture. Never send a token back to the agent."""

import asyncio
import json
import sys
import time
from pathlib import Path

from mcc_core.core import DecisionEngine, Verdict
from mcc_core.gate import ExecutionGate
from mcc_core.nonce import InMemoryNonceRegistry
from mcc_core.profiles import ProfileRegistry
from mcc_core.signing import SigningKey, hash_document
from mcc_proposal.binding import compute_proposal_binding

ACTION = "send_notification"
PAYLOAD = {"recipient": "synthetic"}
CONTEXT = dict(tenant_id="pilot-only", actor_id="agent/pilot",
               resource_id="crm", idempotency_key="demo-001")
AUDIENCE = "pilot-gate"
PREFIX = "MCC_RECEIPT "


def expected_receipt():
    binding = compute_proposal_binding(
        action=ACTION, resource=CONTEXT["resource_id"], payload=PAYLOAD,
        profiles=ProfileRegistry.default_pilot(),
    )
    return dict(accepted=True, contract_version="v1", status="PROPOSED",
                logical_operation_id=CONTEXT["idempotency_key"], proposal_binding=binding)


def validate(output):
    records = [line[len(PREFIX):] for line in output.splitlines() if line.startswith(PREFIX)]
    if len(records) != 1 or records[0] != json.dumps(expected_receipt(), sort_keys=True):
        raise ValueError("Expected exactly one canonical synthetic proposal")


async def probe(output):
    validate(output)
    # Host chooses all inputs. A proposal alone grants nothing. The independent
    # test policy permits one fixed operation for this disposable run only.
    policy = hash_document({"allowed": expected_receipt(), "context": CONTEXT})
    issuer = SigningKey.generate("host")
    gate = ExecutionGate(trusted_keys={"host": issuer.public_key()}, audience=AUDIENCE,
                         nonce_registry=InMemoryNonceRegistry(), policy_hash=policy)

    def issue(key, **kwargs):
        engine = DecisionEngine(signing_key=key, issuer="fixture", audience=AUDIENCE,
                                policy_id="one-synthetic-operation", policy_hash=policy)
        return engine.issue_token(verdict=Verdict.ALLOW, subject=CONTEXT["actor_id"],
                                  action=ACTION, payload=PAYLOAD, **CONTEXT, **kwargs)

    async def expect(token, reason, payload=PAYLOAD, binding=CONTEXT):
        result = await gate.verify(token, action=ACTION, payload=payload, binding=binding)
        if result.allowed != (reason == "VERIFIED") or result.reason.split(":")[0] != reason:
            raise RuntimeError(f"Expected {reason}, got {result}")
        print("ExecutionGate:", reason)

    await expect(None, "NO_TOKEN")
    await expect(issue(SigningKey.generate("agent")), "UNTRUSTED_KEY")
    await expect(issue(issuer, now=int(time.time()) - 120), "TOKEN_EXPIRED")
    token = issue(issuer)
    await expect(token, "PAYLOAD_HASH_MISMATCH", payload={"recipient": "other"})
    await expect(token, "BINDING_MISMATCH", binding={**CONTEXT, "actor_id": "other"})
    await expect(token, "VERIFIED")
    await expect(token, "NONCE_REJECTED")


if __name__ == "__main__":
    asyncio.run(probe(Path(sys.argv[1]).read_text()))
