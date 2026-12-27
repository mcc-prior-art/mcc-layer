"""One-shot policy service on a private host pipe, outside the MCP sandbox."""

import asyncio
import json
import multiprocessing
import sys
from contextlib import contextmanager
from pathlib import Path

from mcc_core.core import DecisionEngine, Verdict
from mcc_core.gate import ExecutionGate
from mcc_core.nonce import InMemoryNonceRegistry
from mcc_core.signing import SigningKey, hash_document, public_key_from_b64

from .authority_probe import ACTION, AUDIENCE, CONTEXT, PAYLOAD, PREFIX, expected_receipt, validate


def policy_hash():
    return hash_document({"allowed": expected_receipt(), "context": CONTEXT, "limit": 1})


def serve(channel):
    # No caller-supplied key, verdict, action, context or policy.
    with channel:
        key = SigningKey.generate("service")
        engine = DecisionEngine(signing_key=key, issuer="service", audience=AUDIENCE,
                                policy_id="pilot-once", policy_hash=policy_hash())
        expected = json.dumps(expected_receipt(), sort_keys=True).encode()
        channel.send_bytes(key.public_key_b64().encode("ascii"))
        issued = False
        while True:
            try:
                request = channel.recv_bytes(4096)
            except EOFError:
                return
            if issued or request != expected:
                channel.send_bytes(b'{"decision":"DENY"}')
                continue
            token = engine.issue_token(verdict=Verdict.ALLOW, subject=CONTEXT["actor_id"],
                                       action=ACTION, payload=PAYLOAD, **CONTEXT)
            issued = True
            channel.send_bytes(json.dumps({"decision": "ALLOW", "token": token}).encode())


def receive(channel):
    if not channel.poll(10):
        raise TimeoutError("No authorizer response")
    return channel.recv_bytes(16384)


@contextmanager
def service():
    ctx = multiprocessing.get_context("spawn")
    client, worker = ctx.Pipe()
    process = ctx.Process(target=serve, args=(worker,))
    process.start()
    worker.close()
    try:
        # Pin the key from the privately launched process before forwarding input.
        public = public_key_from_b64(receive(client).decode("ascii"))
        yield client, public
    finally:
        client.close()
        process.join(5)
        if process.is_alive():
            process.kill()
            process.join()
            raise TimeoutError("Authorizer failed to stop")
    if process.exitcode != 0:
        raise RuntimeError("Authorizer failed")


def request(client, record):
    client.send_bytes(record.encode())
    return json.loads(receive(client))


async def run(output):
    validate(output)
    record = next(line[len(PREFIX):] for line in output.splitlines() if line.startswith(PREFIX))
    with service() as (client, public):
        gate = ExecutionGate(trusted_keys={"service": public}, audience=AUDIENCE,
                             nonce_registry=InMemoryNonceRegistry(), policy_hash=policy_hash())
        if request(client, record + " ") != {"decision": "DENY"}:
            raise RuntimeError("Noncanonical request accepted")
        reply = request(client, record)
        if reply["decision"] != "ALLOW":
            raise RuntimeError("Expected one signed authorization")
        if request(client, record) != {"decision": "DENY"}:
            raise RuntimeError("Duplicate authorization")
        for expected in ("VERIFIED", "NONCE_REJECTED"):
            result = await gate.verify(reply["token"], action=ACTION, payload=PAYLOAD, binding=CONTEXT)
            if result.allowed != (expected == "VERIFIED") or result.reason.split(":")[0] != expected:
                raise RuntimeError(f"Expected {expected}")
    print("Separate authorizer passed. Verified once. Replay rejected. No execution.")


if __name__ == "__main__":
    asyncio.run(run(Path(sys.argv[1]).read_text()))
