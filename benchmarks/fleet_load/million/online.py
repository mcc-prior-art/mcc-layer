"""Online operator-route test. Synthetic credentials; isolated Redis and loopback only."""

import asyncio, os, sys, time, json, uuid, gc, tempfile, multiprocessing as mp
from collections import Counter
from pathlib import Path
from time import perf_counter as now
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from million import entry, config, emit, RealRedisServer
from gateway_probe import (
    Deployment,
    AgentCredentialRegistry,
    serve,
    free_port,
    RequestSigner,
    payment,
    RESOURCE,
    ACTION,
    AuditLog,
    target,
    aiohttp,
)


def generate(start, count, root):
    with open(root / f"{start}.pub", "wb") as f:
        for i in range(count):
            k = Ed25519PrivateKey.generate()
            f.write(k.public_key().public_bytes_raw())
            if i < 2:
                (root / f"{start+i}.key").write_bytes(k.private_bytes_raw())


def main(n):
    assert __debug__ and n % 100 == 0 and n >= 200
    ctx = mp.get_context("fork")
    with tempfile.TemporaryDirectory(dir=os.getcwd()) as lab:
        root = Path(lab)
        tempfile.tempdir = lab
        starts = list(range(0, n, n // 100))
        with ctx.Pool(6) as pool:
            pool.starmap(generate, [(s, n // 100, root) for s in starts])

        def records():
            for s in starts:
                b = (root / f"{s}.pub").read_bytes()
                for j in range(n // 100):
                    yield entry(s + j, b[j * 32 : j * 32 + 32])

        dep = Deployment()
        dep.registry = AgentCredentialRegistry(records())
        assert len(dep.registry._signers) == n
        keys = {
            i: Ed25519PrivateKey.from_private_bytes((root / f"{i}.key").read_bytes())
            for s in starts
            for i in (s, s + 1)
        }
        gc.collect()
        emit(registry=n, targets=len(starts))
        redis = RealRedisServer().start()
        ports = []
        procs = []
        try:
            os.environ.update(
                **config(redis.url),
                MCC_AGENT_SIGNATURE_AUDIENCE="lab",
                MCC_REQUIRE_SIGNED_AGENTS="true",
            )
            for _ in range(5):
                p = free_port()
                while p in ports:
                    p = free_port()
                ports.append(p)
                proc = ctx.Process(target=serve, args=(dep, p, root))
                proc.start()
                procs.append(proc)
            expected = asyncio.run(test(dep, keys, ports, procs, starts))
            seen = set()
            events = Counter()
            revoked = set()
            for p in ports:
                path = (root / str(p)).read_text()
                assert AuditLog.verify_chain(path)
                pending = {}
                with open(path) as f:
                    for line in f:
                        row = json.loads(line)
                        events[row["kind"]] += 1
                        if row["kind"] == "agent_credential_revoked":
                            revoked.add(row["credential_id"])
                        elif row["kind"] == "pre_actuation":
                            tx = row["transaction_id"]
                            assert tx in expected and tx not in seen
                            pending[row["hash"]] = tx
                            seen.add(tx)
                        else:
                            assert (
                                pending.pop(row["audit_ref"]) == row["idempotency_key"]
                                and row["status"] == "EXECUTED"
                            )
                assert not pending
            assert seen == expected and revoked == {f"cred-{i}" for i in starts}
            emit(chains=5, events=events, unique_executions=len(seen))
        finally:
            for p in procs:
                if p.is_alive():
                    p.terminate()
                p.join(5)
                if p.is_alive():
                    p.kill()
                    p.join()
            redis.stop()


async def test(dep, keys, ports, procs, starts):
    urls = [f"http://127.0.0.1:{p}" for p in ports]
    ok = set()
    async with aiohttp.ClientSession(timeout=aiohttp.ClientTimeout(total=20)) as client:
        for _ in range(600):
            try:
                for u in urls:
                    async with client.get(u + "/lab") as r:
                        assert r.status == 200
                break
            except aiohttp.ClientError:
                await asyncio.sleep(0.1)
        else:
            raise RuntimeError("unready")

        async def one(i, u, deny=False):
            actor = f"agent/{i}"
            tx = uuid.uuid4().hex
            body = json.dumps(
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
                credential_id=f"cred-{i}", audience="lab", sign=keys[i].sign
            ).headers("POST", target, body)
            async with client.post(
                u + target, data=body, headers={"content-type": "application/json", **h}
            ) as r:
                data = await r.json()
                if deny:
                    assert (
                        r.status == 403 and data["detail"] == "AGENT_CREDENTIAL_REVOKED"
                    ), data
                else:
                    assert r.status == 200 and data["status"] == "EXECUTED", data
                    ok.add(tx)
            return now()

        for i in starts:
            await asyncio.gather(*(one(i, u) for u in urls))
        emit(preflight_executed=len(ok))
        stop = asyncio.Event()

        async def stream(u):
            count = 0
            while not stop.is_set():
                await one(starts[count % 100] + 1, u)
                count += 1
                await asyncio.sleep(0.01)
            return count

        traffic = [asyncio.create_task(stream(u)) for u in urls[:3]]
        delays = []
        acks = []
        rejected = 0
        for index, i in enumerate(starts):
            if index == 50:
                for p in procs[-2:]:
                    p.kill()
                    p.join(5)
                    assert not p.is_alive()
                urls = urls[:3]
                emit(remaining=len(urls), after_revocations=index, executions=len(ok))
            t = now()
            async with client.post(
                urls[0] + f"/agents/credentials/cred-{i}/revoke",
                headers={"x-operator-key": "op-tenant-A"},
            ) as r:
                data = await r.json()
                assert r.status == 200 and data["shared"] and data["audited"]
            ack = now()
            acks.append((ack - t) * 1000)
            observed = await asyncio.gather(*(one(i, u, True) for u in urls))
            delays.append((max(observed) - ack) * 1000)
            rejected += len(observed)
        stop.set()
        control = await asyncio.gather(*traffic)
        for i in starts:
            await asyncio.gather(*(one(i, u, True) for u in urls))
        assert len(ok) == 500 + sum(control) and min(control) > 0

        def stats(values):
            return [round(sorted(values)[i], 3) for i in [49, 94, 98, 99]]

        emit(
            revocations=len(acks),
            operator_ms=stats(acks),
            last_response_after_ack_ms=stats(delays),
            control=control,
            immediate_denials=rejected,
            final_denials=300,
        )
    return ok


if __name__ == "__main__":
    main(int(sys.argv[1]))
