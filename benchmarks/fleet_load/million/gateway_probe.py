import sys, os, asyncio, json, time, tempfile, gc, uuid, resource, multiprocessing as mp
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from fleet import (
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
)
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from million import entry, emit, config
import aiohttp


def probe(root, N, W, url):
    t = time.perf_counter()

    def entries():
        for w in range(W):
            buf = (root / f"{w}.pub").read_bytes()
            assert len(buf) == 32 * (N // W)
            for j in range(N // W):
                yield entry(w * (N // W) + j, buf[j * 32 : j * 32 + 32])

    dep = Deployment()
    dep.registry = AgentCredentialRegistry(entries())
    assert len(dep.registry._signers) == N
    keys = {}
    for w in range(W):
        buf = (root / f"{w}.lab").read_bytes()
        for j in range(20):
            i = w * (N // W) + j
            keys[i] = Ed25519PrivateKey.from_private_bytes(buf[32 * j : 32 * j + 32])
    gc.collect()
    emit(
        global_registry=len(dep.registry._signers),
        load_s=time.perf_counter() - t,
        peak_kib=resource.getrusage(0).ru_maxrss,
    )
    os.environ.update(
        **config(url),
        MCC_AGENT_SIGNATURE_AUDIENCE="lab",
        MCC_REQUIRE_SIGNED_AGENTS="true",
    )
    with tempfile.TemporaryDirectory(dir=root.resolve()) as lab:
        old = tempfile.tempdir
        tempfile.tempdir = lab
        processes = []
        ports = []
        try:
            for _ in range(5):
                port = free_port()
                while port in ports:
                    port = free_port()
                ports.append(port)
                p = mp.get_context("fork").Process(target=serve, args=(dep, port, lab))
                p.start()
                processes.append(p)
            asyncio.run(check(dep, keys, processes, ports))
            counts = Counter()
            pending = {}
            for port in ports:
                path = Path(lab, str(port)).read_text()
                assert AuditLog.verify_chain(path)
                with open(path) as f:
                    for line in f:
                        x = json.loads(line)
                        counts[x["kind"]] += 1
                        if x["kind"] == "pre_actuation":
                            assert int(x["actor_id"].split("/")[1]) % 10 != 0
                            pending[x["hash"]] = x["idempotency_key"]
                        else:
                            assert (
                                x["status"] == "EXECUTED"
                                and pending.pop(x["audit_ref"]) == x["idempotency_key"]
                            )
            assert not pending and counts["actuation_result"] == 8 * len(keys) * 9 // 10
            emit(verified_chains=len(ports), audit=counts)
        finally:
            for p in processes:
                if p.is_alive():
                    p.terminate()
                p.join(5)
                if p.is_alive():
                    p.kill()
                    p.join()
            tempfile.tempdir = old


async def check(dep, keys, procs, ports):
    urls = [f"http://127.0.0.1:{p}" for p in ports]
    async with aiohttp.ClientSession(timeout=aiohttp.ClientTimeout(total=10)) as client:

        async def counts(u):
            async with client.get(u + "/lab") as r:
                return await r.json()

        for _ in range(600):
            try:
                for u in urls:
                    await counts(u)
                break
            except aiohttp.ClientError:
                await asyncio.sleep(0.1)
        else:
            raise RuntimeError("startup")

        async def one(i, u):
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
                if i % 10 == 0:
                    assert (
                        r.status == 403 and data["detail"] == "AGENT_CREDENTIAL_REVOKED"
                    ), data
                else:
                    assert r.status == 200 and data["status"] == "EXECUTED", data
                return r.status

        async def phase(urls):
            results = Counter()
            for i in keys:
                results.update(await asyncio.gather(*(one(i, u) for u in urls)))
            emit(gateways=len(urls), distinct_keys=len(keys), statuses=results)

        await phase(urls)
        for p in procs[-2:]:
            p.kill()
            p.join(5)
            assert not p.is_alive()
        await phase(urls[:3])
        for u in urls[:3]:
            c = await counts(u)
            assert c["calls"] == c["tokens"] == 2 * len(keys) * 9 // 10
