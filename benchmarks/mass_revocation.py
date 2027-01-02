"""Revoke 100,000 agent credentials through the shared revocation list on a
real Redis while concurrent request traffic runs the same two checks the auth
middleware performs on every agent request (registry lookup, then the
uncached revocation check).

Safety property checked on every request: a credential whose revocation was
acknowledged BEFORE the request's check started must be refused. Counted as
``violations``; must be 0. Afterwards every revoked credential is probed once
(all must be REVOKED) and a sample of untouched ones (all must be ACTIVE).

    MCC_REDIS_URL=redis://127.0.0.1:6379/0 PYTHONPATH=src \\
        python benchmarks/mass_revocation.py [--registry 1000000 --revoke 100000]

Local, single host, self-measured. Measures the layer (registry + shared
list), not an end-to-end HTTP deployment; see docs/REGISTRY_LOOKUP_PERFORMANCE.md.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import random
import sys
import time

from mcc_core.agent_identity import AgentCredentialRegistry, freeze_if_large, hash_agent_key
from mcc_core.mandate import RedisRevocationRegistry, RevocationStatus


def _pct(values, p):
    values = sorted(values)
    return values[min(len(values) - 1, int(round(p / 100 * (len(values) - 1))))]


def _summary_ms(ns):
    return {"count": len(ns), "p50_ms": _pct(ns, 50) / 1e6, "p95_ms": _pct(ns, 95) / 1e6,
            "p99_ms": _pct(ns, 99) / 1e6, "max_ms": max(ns) / 1e6}


async def main_async(args):
    rows = [{"credential_id": f"cred-{i}", "tenant_id": "tenant", "principal_id": f"agent/{i}",
             "key_sha256": hash_agent_key(f"key-{i}"), "status": "active"} for i in range(args.registry)]
    registry = AgentCredentialRegistry(rows)
    del rows
    if args.gc_freeze:
        freeze_if_large(registry)       # what AgentCredentialRegistry.from_file does at startup
    key = f"mcc:bench:revoked-agents:{time.time_ns()}"
    revocations = RedisRevocationRegistry.from_url(args.redis_url, key=key)
    rng = random.Random(args.seed)
    targets = rng.sample(range(args.registry), args.revoke)
    acked_at = {}                       # index -> perf_counter_ns of acknowledgement
    stop = asyncio.Event()
    request_ns, violations, requests, refused, unavailable_checks = [], 0, 0, 0, 0

    async def traffic(worker):
        nonlocal violations, requests, refused, unavailable_checks
        r = random.Random(args.seed + worker)
        while not stop.is_set():
            i = r.choice(targets) if r.random() < 0.5 else r.randrange(args.registry)
            started = time.perf_counter_ns()
            res = registry.authenticate(f"key-{i}")
            status = await revocations.check(res.agent.credential_id)
            if status == RevocationStatus.UNAVAILABLE:
                unavailable_checks += 1
            request_ns.append(time.perf_counter_ns() - started)
            requests += 1
            if status != RevocationStatus.ACTIVE:
                refused += 1
            ack = acked_at.get(i)
            if ack is not None and ack < started and status == RevocationStatus.ACTIVE:
                violations += 1

    revoke_ns, retries = [], []
    sem = asyncio.Semaphore(args.revoke_concurrency)

    async def revoke(i):
        async with sem:
            t = time.perf_counter_ns()
            attempts = 0
            while not await revocations.revoke(f"cred-{i}"):   # refused (503): the operator retries
                attempts += 1
                if attempts > 5:
                    raise RuntimeError("revocation list unavailable")
            retries.append(attempts)
            done = time.perf_counter_ns()
            revoke_ns.append(done - t)
            acked_at[i] = done

    # Open the connection pool before measuring (a cold pool opening 80
    # connections at once is a startup effect, not revocation cost).
    await asyncio.gather(*(revocations.check("warm-up") for _ in range(
        args.revoke_concurrency + args.traffic_workers)))
    workers = [asyncio.create_task(traffic(w)) for w in range(args.traffic_workers)]
    t0 = time.perf_counter()
    # A fixed pool of revokers (not 100k tasks created at once: creating them
    # would stall the event loop for longer than the Redis timeout).
    queue = iter(targets)

    async def revoker():
        for i in queue:
            await revoke(i)
    await asyncio.gather(*(revoker() for _ in range(args.revoke_concurrency)))
    revoke_seconds = time.perf_counter() - t0
    stop.set()
    await asyncio.gather(*workers)

    not_refused = 0
    for i in targets:
        if await revocations.check(f"cred-{i}") != RevocationStatus.REVOKED:
            not_refused += 1
    target_set = set(targets)
    untouched = [i for i in rng.sample(range(args.registry), min(10000, args.registry))
                 if i not in target_set]
    wrongly_refused = 0
    for i in untouched:
        if await revocations.check(f"cred-{i}") != RevocationStatus.ACTIVE:
            wrongly_refused += 1
    await revocations._redis.delete(key)
    await revocations._redis.aclose()
    return {
        "benchmark": "mass_revocation", "registry": args.registry, "revoked": args.revoke,
        "revoke_concurrency": args.revoke_concurrency, "traffic_workers": args.traffic_workers,
        "revoke_seconds": round(revoke_seconds, 2),
        "revocations_per_second": round(args.revoke / revoke_seconds),
        "gc_freeze": args.gc_freeze,
        "revoke_ack": _summary_ms(revoke_ns),
        "revoke_calls_refused_then_retried": sum(retries),
        "requests_during_revocation": requests, "requests_refused": refused,
        "request_checks_unavailable_refused": unavailable_checks,
        "request_check": _summary_ms(request_ns),
        "violations_after_ack": violations,
        "revoked_not_refused_after": not_refused,
        "untouched_sampled": len(untouched), "untouched_wrongly_refused": wrongly_refused,
        "python": sys.version.split()[0], "cpu_count": os.cpu_count(),
        "note": "single host, real redis-server, in-process traffic; self-measured",
    }


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--registry", type=int, default=1_000_000)
    ap.add_argument("--revoke", type=int, default=100_000)
    ap.add_argument("--revoke-concurrency", type=int, default=64)
    ap.add_argument("--traffic-workers", type=int, default=16)
    ap.add_argument("--seed", type=int, default=198)
    ap.add_argument("--no-gc-freeze", dest="gc_freeze", action="store_false")
    ap.add_argument("--redis-url", default=os.environ.get("MCC_REDIS_URL", "redis://127.0.0.1:6379/0"))
    print(json.dumps(asyncio.run(main_async(ap.parse_args())), indent=2))


if __name__ == "__main__":
    main()
