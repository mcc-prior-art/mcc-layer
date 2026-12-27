"""Linux, single-process, closed-loop MCC benchmark. See docs/AGENT_CYCLE_BENCHMARK.md."""

import argparse
import asyncio
import gc
import json
import math
import os
import platform
import subprocess
import tempfile
import threading
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from time import perf_counter_ns as clock

import cryptography

from mcc_core import AuditLog, AuthorityModel, DecisionEngine, ExecutionGate, SigningKey, Verdict
from mcc_core.nonce import InMemoryNonceRegistry
from mcc_core.signing import hash_document, verify_token

STAGES = ("agent_sign", "agent_verify", "policy", "issue", "gate", "audit")
ACTION = "enable_audit"


def rss_kib(field="VmRSS"):
    return int(next(line.split()[1] for line in Path("/proc/self/status").read_text().splitlines()
                    if line.startswith(field + ":")))


def stats(samples):
    ordered = sorted(samples)
    return {f"p{p}_ms": round(ordered[math.ceil(len(ordered) * p / 100) - 1] / 1e6, 5)
            for p in (50, 95, 99)}


class LockedNonces:
    """Protect the dev registry's check/insertion across distinct event loops."""

    def __init__(self):
        self.registry = InMemoryNonceRegistry()
        self.lock = threading.Lock()

    async def consume(self, nonce, *, ttl_seconds):
        # InMemoryNonceRegistry.consume is synchronous inside its coroutine.
        with self.lock:
            return await self.registry.consume(nonce, ttl_seconds=ttl_seconds)


def verify_records(path, expected):
    if not AuditLog.verify_chain(str(path)):
        raise RuntimeError("Invalid audit hash chain")
    with path.open() as stream:
        seen = Counter((e["actor"], e["jti"], e["payload_hash"]) for e in map(json.loads, stream))
    if len({e[1] for e in seen}) != len(expected) or seen != Counter(expected) or len(seen) != len(expected):
        raise RuntimeError("Missing, duplicate or unexpected audit entries")
    return len(seen)


def parallel(n, workers, work):
    # Partition once to keep queue allocations out of the per-operation path.
    barrier = threading.Barrier(workers, timeout=30)

    def worker(offset):
        async def loop():
            barrier.wait()
            start = clock()
            for i in range(offset, n, workers):
                await work(i)
            return start, clock()
        return asyncio.run(loop())

    with ThreadPoolExecutor(max_workers=workers) as pool:
        spans = list(pool.map(worker, range(workers)))
    return (max(end for _, end in spans) - min(start for start, _ in spans)) / 1e9


def run(n, workers, directory, isolated=False):
    if not 1 <= workers <= n:
        raise ValueError("Require 1 <= workers <= agents")
    fs = subprocess.check_output(["findmnt", "-no", "FSTYPE", "-T", str(directory)], text=True).strip()
    if fs in ("tmpfs", "ramfs"):
        raise ValueError("Choose a disk-backed directory for audit")
    issuer = SigningKey.generate("issuer")
    if not verify_token(issuer.sign_token({"warmup": True}), issuer.public_key()):
        raise RuntimeError("Crypto initialization failed")
    gc.collect()
    baseline = rss_kib()
    keys = [None] * n
    generation = [0] * n

    async def generate(i):
        start = clock()
        keys[i] = SigningKey.generate(f"agent/{i}")
        generation[i] = clock() - start

    key_seconds = parallel(n, workers, generate)
    public = {key.kid: key.public_key() for key in keys}
    key_rss = rss_kib()
    if len({key.public_key_b64() for key in keys}) != n:
        raise RuntimeError("Non-unique keys")
    policy = {"mandates": {actor: [{"authority": "lab.audit"}] for actor in public},
              "policies": [{"action": ACTION, "requires": "lab.audit", "on_mandate": "ALLOW",
                            "on_violation": "DENY", "without_mandate": "DENY"}], "default": "DENY"}
    model = AuthorityModel.from_config(policy)
    digest = hash_document(policy)
    del policy
    engine = DecisionEngine(signing_key=issuer, issuer="lab", audience="lab",
                            policy_id="bench", policy_hash=digest, token_ttl_seconds=240)
    gate = ExecutionGate(trusted_keys={"issuer": issuer.public_key()}, audience="lab",
                         policy_hash=digest, nonce_registry=LockedNonces())
    path = directory / "audit.jsonl"
    if path.exists():
        raise FileExistsError(path)
    audit = AuditLog(str(path))
    ready = rss_kib()
    expected = [None] * n
    samples = [[0] * n for _ in STAGES]
    totals = [0] * n

    def sign(i, _):
        return keys[i].sign_token({"actor": keys[i].kid, "action": ACTION, "asset": f"lab-{i}"})

    def verify(i, request):
        actor = keys[i].kid
        if (request["kid"] != actor or request["actor"] != actor
                or request["action"] != ACTION or not verify_token(request, public[actor])):
            raise RuntimeError("Unverified proposal")
        return {"asset": request["asset"]}

    def decide(i, payload):
        decision = model.evaluate(identity=keys[i].kid, action=ACTION, context=payload)
        if decision.verdict != Verdict.ALLOW or decision.forward_context != payload:
            raise RuntimeError("Unexpected policy outcome")
        return decision

    def issue(i, decision):
        payload = decision.forward_context
        token = engine.issue_token(verdict=decision.verdict, subject=keys[i].kid,
                                   action=ACTION, payload=payload)
        return token, payload

    async def check(i, value):
        token, payload = value
        result = await gate.verify(token, action=ACTION, payload=payload, binding={"sub": keys[i].kid})
        if not result.allowed:
            raise RuntimeError(result.reason)
        return keys[i].kid, token["jti"], token["payload_hash"]

    def append(i, entry):
        actor, jti, payload_hash = entry
        audit.append({"actor": actor, "jti": jti, "payload_hash": payload_hash,
                      "action": ACTION, "result": "VERIFIED"})
        expected[i] = entry

    operations = (sign, verify, decide, issue, check, append)

    async def cycle(i):
        value = None
        start = previous = clock()
        for j, op in enumerate(operations):
            value = await op(i, value) if op is check else op(i, value)
            end = clock()
            samples[j][i] = end - previous
            previous = end
        totals[i] = end - start

    result = {"agents": n, "threads": workers, "mode": "isolated" if isolated else "cycle",
              "python": platform.python_version(), "cryptography": cryptography.__version__,
              "filesystem_stat": fs, "cpu_affinity_count": len(os.sched_getaffinity(0)),
              "keygen": {"ops_s": round(n / key_seconds, 2), **stats(generation)}}
    if isolated:
        # A separate invocation keeps these buffers out of full-cycle memory results.
        values = [None] * n
        for j, op in enumerate(operations):
            async def stage(i, fn=op, column=samples[j]):
                start = clock()
                values[i] = await fn(i, values[i]) if fn is check else fn(i, values[i])
                column[i] = clock() - start
            seconds = parallel(n, workers, stage)
            result[STAGES[j]] = {"ops_s": round(n / seconds, 2), **stats(samples[j])}
    else:
        seconds = parallel(n, workers, cycle)
        result["cycle"] = {"ops_s": round(n / seconds, 2), "seconds": seconds, **stats(totals)}
        for name, column in zip(STAGES, samples):
            result[name] = {**stats(column), "mean_ms": sum(column) / n / 1e6}
    result["rss_kib"] = {"baseline": baseline, "keys_and_public_registry": key_rss,
                         "ready": ready, "after": rss_kib(),
                         "peak_before_validation": rss_kib("VmHWM")}
    result["verified_records"] = verify_records(path, expected)
    return result


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--agents", type=int, default=10000)
    parser.add_argument("--threads", type=int, required=True, choices=(1, 4, 8))
    parser.add_argument("--isolated", action="store_true")
    parser.add_argument("--disk", type=Path, default=Path.cwd())
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(dir=args.disk) as tmp:
        print(json.dumps(run(args.agents, args.threads, Path(tmp), args.isolated), sort_keys=True))
