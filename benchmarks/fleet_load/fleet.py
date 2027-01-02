"""Linux-only local experiment. Run from repo root with PYTHONPATH=src:sdk/python/src:."""

import os, time, asyncio, json, multiprocessing as mp, tempfile, uuid, argparse, shutil
from pathlib import Path
from collections import Counter
from time import perf_counter as now
import uvicorn, aiohttp, psutil
from tests.ha._redis_lab import RealRedisServer, free_port
from tests.test_v05_agent_identity_http import (
    Deployment,
    AgentCredentialRegistry,
    SigningKey,
    ACTION,
    RESOURCE,
    payment,
    AuditLog,
)
from mcc_client.request_signing import RequestSigner

target = "/mandates/execute"


def serve(dep, port, root):
    gateway = dep.gateway()

    @gateway.client.app.get("/lab")
    def report():
        return dict(calls=len(gateway.calls), tokens=len(gateway.tokens))

    Path(root, str(port)).write_text(gateway.audit_path)
    uvicorn.run(
        gateway.client.app,
        host="127.0.0.1",
        port=port,
        log_level="error",
        access_log=False,
    )


async def run(dep, ports, redis, processes, root, args, keys):
    urls = [f"http://127.0.0.1:{port}" for port in ports]
    metrics = [psutil.Process(p.pid) for p in processes + [redis.proc]] + [
        psutil.Process()
    ]

    def cpu():
        return [sum(p.cpu_times()[:2]) for p in metrics]

    async with aiohttp.ClientSession(timeout=aiohttp.ClientTimeout(total=25)) as client:

        async def counts():
            return [await (await client.get(u + "/lab")).json() for u in urls]

        for _ in range(200):
            try:
                await counts()
                break
            except aiohttp.ClientError:
                await asyncio.sleep(0.05)
        else:
            raise RuntimeError("Gateway startup failed")

        async def execute(i, g):
            t = now()
            actor = f"agent/{i}"
            tx = uuid.uuid4().hex
            data = json.dumps(
                dict(
                    actor=actor,
                    mandate=dep.mandate(subject=actor),
                    action=ACTION,
                    resource=RESOURCE,
                    context=payment(),
                    transaction_id=tx,
                    idempotency_key=tx,
                )
            ).encode()
            h = RequestSigner(
                credential_id=f"cred-{i}",
                audience="lab",
                sign=keys[i]._private_key.sign,
            ).headers("POST", target, data)
            async with client.post(
                urls[g] + target,
                data=data,
                headers={"content-type": "application/json", **h},
            ) as r:
                obj = await r.json(content_type=None)
                return (
                    r.status,
                    obj.get("status", obj.get("detail")),
                    obj.get("audit_ref"),
                    (now() - t) * 1000,
                )

        async def stage(n, width, offset=0):
            seq = iter(range(n))
            startcpu = cpu()
            t = now()

            async def worker():
                return [
                    await execute((i + offset) % args.agents, i % len(urls))
                    for i in seq
                ]

            rows = sum(await asyncio.gather(*(worker() for _ in range(width))), [])
            elapsed = now() - t
            dist = sorted(r[3] for r in rows)
            ok = [r[2] for r in rows if r[:2] == (200, "EXECUTED") and r[2]]
            print(
                json.dumps(
                    dict(
                        n=n,
                        width=width,
                        seconds=elapsed,
                        executed_s=len(ok) / elapsed,
                        latency_ms=[dist[(n * q - 1) // 100] for q in (50, 95, 99)],
                        cpu_cores=[
                            round((a - b) / elapsed, 3) for a, b in zip(cpu(), startcpu)
                        ],
                        rss_mib=[
                            round(p.memory_info().rss / 2**20, 1) for p in metrics
                        ],
                        unique_refs=len(set(ok)),
                        statuses=dict(Counter(str(r[:2]) for r in rows)),
                    )
                ),
                flush=True,
            )
            if len(set(ok)) != n:
                raise RuntimeError(str(rows[:2]))

        total = 0
        for width in args.widths:
            await stage(args.sample, width)
            total += args.sample
        await stage(args.agents, args.workers)
        total += args.agents
        before = await counts()
        assert sum(r["calls"] for r in before) == total
        if getattr(args, "performance_only", False):
            for port in ports:
                assert AuditLog.verify_chain(Path(root, str(port)).read_text())
            print(json.dumps(dict(verified_chains=len(ports), calls=total)), flush=True)
            return

        async def revoke(i):
            async with client.post(
                urls[0] + f"/agents/credentials/cred-{i}/revoke",
                headers={"x-operator-key": "op-tenant-A"},
            ) as r:
                assert r.status == 200 and (await r.json())["shared"]

        m = min(100, args.agents - 1)
        t = now()
        await asyncio.gather(
            *(revoke(i) for i in range(m)),
            stage(m, 6, m) if args.agents >= 2 * m else asyncio.sleep(0),
        )
        done = now()
        pre = await counts()

        async def probe(g):
            rows = [await execute(i, g) for i in range(m)]
            return dict(
                gateway=g,
                blocked=sum(r[:2] == (403, "AGENT_CREDENTIAL_REVOKED") for r in rows),
                first_ms=rows[0][3],
            )

        results = await asyncio.gather(*(probe(g) for g in range(len(urls))))
        print(
            json.dumps(dict(revoked=m, batch_with_traffic_s=done - t, results=results)),
            flush=True,
        )
        assert all(x["blocked"] == m for x in results) and await counts() == pre
        for g in range(len(urls)):
            assert (await execute(m, g))[:2] == (200, "EXECUTED")
        healthy = await counts()
        processes[-1].terminate()
        processes[-1].join(10)
        assert not processes[-1].is_alive()
        urls.pop()
        for g in range(len(urls)):
            assert (await execute(m, g))[:2] == (200, "EXECUTED")
        prior = await counts()
        redis.kill()
        failed = await asyncio.gather(*(execute(m, g) for g in range(len(urls))))
        print(
            json.dumps(
                dict(
                    survivors=len(urls),
                    redis_down=[r[:2] for r in failed],
                    before=before,
                )
            ),
            flush=True,
        )
        post = await counts()
        print(
            json.dumps(
                dict(
                    redis_expected_503=all(r[0] == 503 for r in failed),
                    unchanged=prior == post,
                )
            ),
            flush=True,
        )
        assert prior == post and all(r[0] in (401, 503) for r in failed)
        for port in ports:
            path = Path(root, str(port)).read_text()
            assert AuditLog.verify_chain(path)
        print(
            json.dumps(
                dict(
                    verified_chains=len(ports),
                    calls=sum(r["calls"] for r in healthy) + len(urls),
                )
            ),
            flush=True,
        )


def experiment(args):
    assert (
        __debug__
        and args.gateways >= (1 if getattr(args, "performance_only", False) else 2)
        and args.agents >= 2
    )
    with tempfile.TemporaryDirectory(dir=os.getcwd()) as root:
        tempfile.tempdir = root
        redis = RealRedisServer().start()
        processes = []
        try:
            os.environ.update(
                MCC_REVOCATION_BACKEND="redis",
                MCC_REDIS_URL=redis.url,
                MCC_AGENT_SIGNATURE_AUDIENCE="lab",
                MCC_REQUIRE_SIGNED_AGENTS="true",
                MCC_NONCE_BACKEND="redis",
            )
            dep = Deployment()
            keys = [SigningKey.generate(f"cred-{i}") for i in range(args.agents)]
            dep.registry = AgentCredentialRegistry(
                [
                    dict(
                        credential_id=k.kid,
                        tenant_id="tenant-A",
                        principal_id=f"agent/{i}",
                        status="active",
                        public_key=k.public_key_b64(),
                    )
                    for i, k in enumerate(keys)
                ]
            )
            ports = []
            for i in range(args.gateways):
                port = free_port()
                while port in ports:
                    port = free_port()
                ports.append(port)
                p = mp.get_context("fork").Process(target=serve, args=(dep, port, root))
                p.start()
                processes.append(p)
            asyncio.run(run(dep, ports, redis, processes, root, args, keys))
        finally:
            for p in processes:
                if p.is_alive():
                    p.terminate()
                p.join(5)
                if p.is_alive():
                    p.kill()
                    p.join()
            redis.stop()


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    for k, v in [
        ("agents", 100000),
        ("sample", 1000),
        ("workers", 12),
        ("gateways", 3),
    ]:
        parser.add_argument("--" + k, type=int, default=v)
    parser.add_argument("--widths", nargs="*", type=int, default=[1, 3, 6, 12, 24, 48])
    args = parser.parse_args()
    experiment(args)
