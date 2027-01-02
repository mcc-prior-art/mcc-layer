"""Run only on an isolated Linux test machine; no remote endpoints."""

import os, sys, asyncio, json, time, tempfile, gc, resource, multiprocessing as mp
from pathlib import Path
from collections import Counter
from time import perf_counter as clock
from tests.ha._redis_lab import RealRedisServer
from mcc_core.agent_identity import AgentCredentialRegistry
from mcc_core.agent_signature import (
    AgentAuthMiddleware,
    AgentRequestVerifier,
    resolve_caller,
    agent_revocations_from_env,
)
from mcc_core.nonce import nonce_registry_from_env
from mcc_client.request_signing import RequestSigner, SIGNATURE_HEADER
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
import base64


def emit(**fields):
    print(json.dumps(fields), flush=True)


def entry(i, pub):
    return dict(
        credential_id=f"cred-{i}",
        principal_id=f"agent/{i}",
        tenant_id="tenant-A",
        status="active",
        public_key=base64.b64encode(pub).decode(),
    )


def config(url):
    return dict(
        MCC_NONCE_BACKEND="redis", MCC_REVOCATION_BACKEND="redis", MCC_REDIS_URL=url
    )


def worker(*args):
    asyncio.run(part(*args))


async def part(w, n, root, url, barrier, released, width):
    start = clock()
    keys = [Ed25519PrivateKey.generate() for _ in range(n)]
    pubs = b"".join(k.public_key().public_bytes_raw() for k in keys)
    (root / f"{w}.pub").write_bytes(pubs)
    (root / f"{w}.lab").write_bytes(b"".join(k.private_bytes_raw() for k in keys[:20]))
    reg = AgentCredentialRegistry(
        [entry(w * n + j, pubs[32 * j : 32 * j + 32]) for j in range(n)]
    )
    del pubs
    cfg = config(url)

    async def endpoint(scope, receive, send):
        agent = resolve_caller(reg, scope, None, tenant_id="tenant-A").agent
        assert agent.principal_id == (await receive())["body"].decode()
        if cycle is not None:
            await cycle.perform(agent)
        await send(dict(type="http.response.start", status=200))

    middleware = AgentAuthMiddleware(
        endpoint,
        registry=reg,
        revocations=agent_revocations_from_env(cfg),
        verifier=AgentRequestVerifier(
            registry=reg, audience="lab", nonce_registry=nonce_registry_from_env(cfg)
        ),
    )
    cycle = None
    active = peak = 0
    results = Counter()
    times = []

    async def submit(j):
        nonlocal active, peak
        active += 1
        peak = max(peak, active)
        t = clock()
        i = w * n + j
        body = f"agent/{i}".encode()
        signed = RequestSigner(
            credential_id=f"cred-{i}", audience="lab", sign=keys[j].sign
        ).headers("POST", "/check", body)
        scope = dict(
            type="http",
            method="POST",
            path="/check",
            headers=[
                (SIGNATURE_HEADER.lower().encode(), signed[SIGNATURE_HEADER].encode())
            ],
        )

        async def receive():
            return dict(type="http.request", body=body)

        messages = []

        async def send(m):
            messages.append(m)

        await middleware(scope, receive, send)
        active -= 1
        status = messages[0]["status"]
        return (
            "accepted"
            if status == 200
            else str(status) + " " + json.loads(messages[-1]["body"])["detail"]
        ), (clock() - t) * 1000

    async def preflight(offset):
        for j in range(offset * 10, n, 10 * width):
            assert (await submit(j))[0] == "accepted"

    await asyncio.gather(*(preflight(i) for i in range(width)))
    if os.getenv("LAB_CYCLE") == "1":
        from cycle import Cycle

        cycle = Cycle(root, w, n, cfg, middleware.revocations)
    peak = 0
    # Each coroutine is started and parked on a shared event before the cross-process barrier.
    launch = asyncio.Event()
    revoked_ready = asyncio.Event()

    async def watch():
        while not released.is_set():
            await asyncio.sleep(0.02)
        revoked_ready.set()

    slots = asyncio.Semaphore(width)
    ready = 0

    async def agent(j):
        nonlocal ready
        ready += 1
        await launch.wait()
        if j % 10 == 0:
            await revoked_ready.wait()
        async with slots:
            status, dt = await submit(j)
            results[("revoked" if j % 10 == 0 else "live") + " " + status] += 1
            times.append(dt)
            if len(times) % 10000 == 0:
                emit(worker=w, completed=len(times), seconds=clock() - t)

    gc.collect()
    gc.disable()
    tasks = [asyncio.create_task(agent(j)) for j in range(n)]
    await asyncio.sleep(0)
    assert ready == n and all(not t.done() for t in tasks)
    emit(worker=w, ready=ready, preflight=n // 10, setup_s=clock() - start)
    barrier.wait(timeout=180)
    t = clock()
    launch.set()
    watcher = asyncio.create_task(watch())
    # Await individually to avoid a second million callback objects.
    for k, task in enumerate(tasks):
        await task
        if (k + 1) % (max(1, n // 4)) == 0:
            emit(worker=w, finished=k + 1, seconds=clock() - t)
    elapsed = clock() - t
    times.sort()
    record = dict(
        worker=w,
        n=n,
        counts=dict(results),
        seconds=elapsed,
        peak=peak,
        peak_kib=resource.getrusage(0).ru_maxrss,
        service_ms=[times[(len(times) * q - 1) // 100] for q in (50, 95, 99)],
    )
    if cycle is not None:
        record["reconciled"] = cycle.verify()
    (root / f"{w}.json").write_text(json.dumps(record))
    emit(**record)
    gc.enable()


async def revoke(url, N):
    registry = agent_revocations_from_env(config(url))

    async def batch(offset):
        count = 0
        for i in range(offset * 10, N, 320):
            if await registry.revoke(f"cred-{i}"):
                count += 1
        return count

    return sum(await asyncio.gather(*(batch(i) for i in range(32))))


def run(N, W, width):
    assert __debug__ and N % (W * 10) == 0 and N // W >= 20
    ctx = mp.get_context("fork")
    with tempfile.TemporaryDirectory(dir=".") as tmp:
        root = Path(tmp)
        redis = RealRedisServer().start()
        barrier = ctx.Barrier(W + 1)
        released = ctx.Event()
        procs = []
        try:
            for w in range(W):
                p = ctx.Process(
                    target=worker,
                    args=(w, N // W, root, redis.url, barrier, released, width),
                )
                p.start()
                procs.append(p)
            barrier.wait(timeout=180)
            start = clock()
            emit(all_ready=N, shards=W, limit=W * width)
            count = asyncio.run(revoke(redis.url, N))
            released.set()
            emit(acknowledged=count, seconds=clock() - start)
            assert count == N // 10
            for p in procs:
                p.join(1200)
                assert p.exitcode == 0
            elapsed = clock() - start
            records = [json.loads((root / f"{w}.json").read_text()) for w in range(W)]
            totals = sum((Counter(r["counts"]) for r in records), Counter())
            emit(total=N, elapsed=elapsed, rate=N / elapsed, counts=totals)
            # A second, independent phase builds one global registry and probes the real Gateway routes.
            from gateway_probe import probe

            probe(root, N, W, redis.url)
            assert totals == Counter(
                {
                    "live accepted": N * 9 // 10,
                    "revoked 403 AGENT_CREDENTIAL_REVOKED": N // 10,
                }
            )
        finally:
            for p in procs:
                if p.is_alive():
                    p.kill()
                p.join()
            redis.stop()


if __name__ == "__main__":
    run(*map(int, sys.argv[1:]))
