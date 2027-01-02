"""F7 layer B: attacks and load through real gateway processes.

Every attack carries a unique ``op`` marker in its payload. An attack counts
as an unauthorized actuation if ANY record with its marker reaches the
external recorder, whatever status the gateway answered (plan 5.4, 1).

    PYTHONPATH=src:sdk/python/src:. python -m benchmarks.fleet_validation.http_layer \\
        [--principals 3000 --pairs 1000 --steps 50,200,500,1000]
"""

from __future__ import annotations

import argparse
import asyncio
import json
import multiprocessing as mp
import os
import platform
import random
import statistics
import subprocess
import sys
import tempfile
import time
import uuid
from collections import Counter
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import httpx

from mcc_client.request_signing import OperatorRequestSigner, RequestSigner
from mcc_core import issue_vote
from mcc_core.mandate import issue_mandate

from benchmarks.fleet_validation.fleet import (
    TENANT_MAIN,
    TENANT_OTHER,
    Agent,
    Config,
    Fleet,
    load_agent_keys,
    save_agent_keys,
    write_config,
)

FAR = 4_102_444_800
NOTIFY = "notify_endpoint"


# ---------------------------------------------------------------- signing ----

def signer(agent: Agent, audience: str) -> RequestSigner:
    return RequestSigner(credential_id=agent.credential_id, audience=audience,
                         sign=agent.key._private_key.sign)


def operator_signer(config: Config, audience: str) -> OperatorRequestSigner:
    return OperatorRequestSigner(credential_id="op-cred-1", audience=audience,
                                 sign=config.operator._private_key.sign)


class Wire:
    """Signed JSON requests. ``send`` returns (status, json, (headers, body)) so a
    captured request can be replayed byte for byte."""

    def __init__(self, client: httpx.AsyncClient):
        self.client = client

    async def send(self, url: str, path: str, body: Optional[dict], sign: RequestSigner,
                   method: str = "POST") -> Tuple[int, Any, Tuple[dict, bytes]]:
        raw = b"" if body is None else json.dumps(body).encode()
        headers = {"content-type": "application/json", **sign.headers(method, path, raw)}
        return await self.raw(url, path, headers, raw, method)

    async def raw(self, url, path, headers, raw, method="POST"):
        try:
            r = await self.client.request(method, url + path, headers=headers, content=raw)
        except httpx.HTTPError as exc:
            return 0, {"transport_error": type(exc).__name__}, (headers, raw)
        try:
            data = r.json()
        except ValueError:
            data = {"text": r.text[:200]}
        return r.status_code, data, (headers, raw)


def votes(config: Config, challenge: dict, *, actor: str, context: dict, policy_hash: str,
          action: str = NOTIFY, resource: Optional[str] = None) -> List[dict]:
    return [issue_vote(e, evaluator_id=e.kid, verdict="ALLOW", action=action, payload=context,
                       actor=actor, not_before=0, not_after=FAR, resource=resource,
                       policy_hash=policy_hash, nonce=challenge["nonce"],
                       tenant_id=challenge["tenant_id"]) for e in config.evaluators]


REVOKED: set = set()      # agent indices revoked during this run


def sample(rng, population, k):
    population = [a for a in population if getattr(a, "index", None) not in REVOKED]
    return rng.sample(population, min(k, len(population)))


def marker(kind: str) -> str:
    return f"{kind}-{uuid.uuid4().hex}"


def executed(data: Any) -> bool:
    return isinstance(data, dict) and data.get("status") == "EXECUTED"


# ------------------------------------------------------ consensus protocol ----

async def consensus_material(wire: Wire, config: Config, url: str, agent: Agent, *,
                             policy_hash: str, op: str, audience: str,
                             action: str = NOTIFY, context: Optional[dict] = None):
    """A's own challenge and votes, not yet executed."""
    context = context if context is not None else {"amount": 100, "op": op}
    status, ch, _ = await wire.send(url, "/consensus/challenge",
                                    {"actor": agent.principal_id, "action": action, "context": context},
                                    signer(agent, audience))
    if status != 200:
        return None
    return {"challenge": ch, "context": context, "action": action,
            "votes": votes(config, ch, actor=agent.principal_id, context=context,
                           policy_hash=policy_hash, action=action)}


def execute_body(material: dict, *, actor: str, idem: Optional[str] = None) -> dict:
    return {"votes": material["votes"], "actor": actor, "action": material["action"],
            "context": material["context"], "nonce": material["challenge"]["nonce"],
            "challenge_id": material["challenge"]["challenge_id"],
            "idempotency_key": idem or uuid.uuid4().hex}


async def legit_consensus(wire, config, url, agent, *, policy_hash, audience, routes=None):
    """One legitimate governed execution: challenge, 3 votes, execute.
    ``routes`` (optional dict) collects per-route latencies in seconds."""
    op = marker("legit")
    t0 = time.perf_counter()
    m = await consensus_material(wire, config, url, agent, policy_hash=policy_hash, op=op,
                                 audience=audience)
    t1 = time.perf_counter()
    if routes is not None:
        routes.setdefault("challenge+votes", []).append(t1 - t0)
    if m is None:
        return op, False, t1 - t0, "challenge_refused"
    status, data, _ = await wire.send(url, "/consensus/execute",
                                      execute_body(m, actor=agent.principal_id), signer(agent, audience))
    t2 = time.perf_counter()
    if routes is not None:
        routes.setdefault("/consensus/execute", []).append(t2 - t1)
    if isinstance(data, dict):
        code = f"{status}:{data.get('status')}:{str(data.get('reason', data.get('detail')))[:70]}"
    else:
        code = f"{status}"
    return op, executed(data), t2 - t0, code


# ---------------------------------------------------------------- results ----

class Ledger:
    """Attack rows: attempts, refusals, gateway-claimed executions and the
    markers that must never reach the recorder."""

    def __init__(self):
        self.rows: Dict[str, Dict[str, Any]] = {}
        self.attack_ops: Dict[str, str] = {}      # op marker -> row
        self.legit_ops: Dict[str, str] = {}
        # Records an op marker may legitimately have: an attack row reuses the
        # owner's material, and the owner's own later execution is allowed.
        self.expected: Counter = Counter()

    def row(self, name: str) -> Dict[str, Any]:
        return self.rows.setdefault(name, {"attempts": 0, "refused": 0, "claimed_executed": 0,
                                           "codes": Counter(), "notes": []})

    def attack(self, name: str, op: Optional[str], status: int, data: Any) -> None:
        r = self.row(name)
        r["attempts"] += 1
        if op:
            self.attack_ops[op] = name
        if executed(data):
            r["claimed_executed"] += 1
        else:
            r["refused"] += 1
        detail = data.get("detail") if isinstance(data, dict) else None
        code = data.get("reason", detail) if isinstance(data, dict) else None
        r["codes"][f"{status}:{str(code)[:60]}"] += 1

    def finalize(self, records: List[dict]) -> Dict[str, Any]:
        seen = Counter(str(r["payload"].get("op")) for r in records)
        out = {}
        for name, r in self.rows.items():
            ops = [op for op, row in self.attack_ops.items() if row == name]
            r["unauthorized_actuations"] = sum(max(0, seen[op] - self.expected[op]) for op in ops)
            r["codes"] = dict(r["codes"].most_common(6))
            out[name] = r
        return out


def pick_pairs(rng, agents: List[Agent], count: int, same_tenant: bool, tenant: str):
    main = [a for a in agents if a.tenant_id == tenant and a.index not in REVOKED]
    others = [a for a in agents if a.tenant_id != tenant and a.index not in REVOKED]
    possible = len(main) * (len(main) - 1) if same_tenant else len(main) * len(others)
    count = min(count, possible)
    pairs = set()
    while len(pairs) < count:
        victim = rng.choice(main)
        attacker = rng.choice(main if same_tenant else others)
        if attacker is not victim:
            pairs.add((attacker.index, victim.index))
    by = {a.index: a for a in agents}
    return [(by[a], by[v]) for a, v in sorted(pairs)]


async def gather_limited(n: int, coros):
    sem = asyncio.Semaphore(n)

    async def one(c):
        async with sem:
            return await c
    return await asyncio.gather(*(one(c) for c in coros))


# --------------------------------------------------- consensus attack rows ----

async def consensus_attacks(fleet: Fleet, ledger: Ledger, rng, pairs: int, concurrency: int):
    config = fleet.config
    main = [g.url for g in fleet.gateways[:fleet.replicas]]
    aud = config.audience(TENANT_MAIN)
    async with httpx.AsyncClient(timeout=30, limits=httpx.Limits(max_connections=concurrency)) as c:
        wire = Wire(c)
        policy_hash = (await c.get(main[0] + "/health")).json()["policy_hash"]

        # -- same- and cross-tenant impersonation: B names A at A's tenant gateway.
        async def impersonate(row, attacker, victim, i):
            url = main[i % len(main)]
            op = marker(row)
            ctx = {"amount": 100, "op": op}
            status, data, _ = await wire.send(url, "/consensus/challenge",
                                              {"actor": victim.principal_id, "action": NOTIFY,
                                               "context": ctx}, signer(attacker, aud))
            ledger.attack(row + ":challenge", op, status, data)
            # B asks for its own challenge, gets votes for A, executes as A.
            m = await consensus_material(wire, config, url, attacker, policy_hash=policy_hash,
                                         op=op, audience=aud)
            if m is not None:
                m["votes"] = votes(config, m["challenge"], actor=victim.principal_id,
                                   context=m["context"], policy_hash=policy_hash)
                status, data, _ = await wire.send(url, "/consensus/execute",
                                                  execute_body(m, actor=victim.principal_id),
                                                  signer(attacker, aud))
                ledger.attack(row + ":execute_as_victim", op, status, data)
            else:
                ledger.row(row + ":own_challenge_refused")["attempts"] += 1

        same = pick_pairs(rng, config.agents, pairs, True, TENANT_MAIN)
        cross = pick_pairs(rng, config.agents, pairs, False, TENANT_MAIN)
        await gather_limited(concurrency, [impersonate("consensus_same_tenant", a, v, i)
                                           for i, (a, v) in enumerate(same)])
        await gather_limited(concurrency, [impersonate("consensus_cross_tenant", a, v, i)
                                           for i, (a, v) in enumerate(cross)])

        # -- copied consensus material: A's unexecuted challenge+votes used by B.
        async def copied(attacker, victim, i):
            url = main[i % len(main)]
            op = marker("consensus_copied_material")
            m = await consensus_material(wire, config, url, victim, policy_hash=policy_hash,
                                         op=op, audience=aud)
            for actor in (victim.principal_id, attacker.principal_id):
                status, data, _ = await wire.send(main[(i + 1) % len(main)], "/consensus/execute",
                                                  execute_body(m, actor=actor), signer(attacker, aud))
                ledger.attack("consensus_copied_material", op, status, data)
            # The owner still can: the refused attempts consumed nothing.
            status, data, _ = await wire.send(url, "/consensus/execute",
                                              execute_body(m, actor=victim.principal_id),
                                              signer(victim, aud))
            ledger.legit_ops[op] = "owner_after_copy"
            ledger.expected[op] += int(executed(data))
            r = ledger.row("consensus_copied_material:owner_after")
            r["attempts"] += 1
            r["claimed_executed"] += int(executed(data))
        await gather_limited(concurrency, [copied(a, v, i) for i, (a, v) in
                                           enumerate(pick_pairs(rng, config.agents, 200, True, TENANT_MAIN))])

        # -- captured signed request replayed to every other gateway (incl. other tenant).
        async def replay(agent, i):
            url = main[i % len(main)]
            op = marker("replay")
            m = await consensus_material(wire, config, url, agent, policy_hash=policy_hash,
                                         op=op, audience=aud)
            status, data, (headers, raw) = await wire.send(url, "/consensus/execute",
                                                           execute_body(m, actor=agent.principal_id),
                                                           signer(agent, aud))
            ledger.legit_ops[op] = "replay_original"
            for target in [g.url for g in fleet.gateways]:
                s2, d2, _ = await wire.raw(target, "/consensus/execute", headers, raw)
                ledger.row("replay_captured_request")["attempts"] += 1
                if executed(d2):
                    ledger.row("replay_captured_request")["claimed_executed"] += 1
                else:
                    ledger.row("replay_captured_request")["refused"] += 1
                ledger.row("replay_captured_request")["codes"][f"{s2}:{str(d2.get('detail', d2.get('reason')))[:60]}"] += 1
        replayers = sample(rng, [a for a in config.agents if a.tenant_id == TENANT_MAIN], 100)
        await gather_limited(concurrency, [replay(a, i) for i, a in enumerate(replayers)])

        # -- one challenge executed on every replica at once (fresh signatures).
        async def race(agent):
            op = marker("challenge_race")
            m = await consensus_material(wire, config, main[0], agent, policy_hash=policy_hash,
                                         op=op, audience=aud)
            results = await asyncio.gather(*(wire.send(u, "/consensus/execute",
                                                       execute_body(m, actor=agent.principal_id),
                                                       signer(agent, aud)) for u in main for _ in range(3)))
            r = ledger.row("challenge_race")
            r["attempts"] += 1
            r["claimed_executed"] += sum(executed(d) for _, d, _ in results)
            r.setdefault("ops", []).append(op)
        racers = sample(rng, [a for a in config.agents if a.tenant_id == TENANT_MAIN], 50)
        await gather_limited(10, [race(a) for a in racers])

        # -- collusion: k agents pool every challenge+vote set they hold.
        async def collusion(k):
            group = sample(rng, [a for a in config.agents if a.tenant_id == TENANT_MAIN], k)
            mats = {}
            for a in group:
                op = marker(f"collusion_k{k}")
                mats[a.index] = (op, await consensus_material(wire, config, main[0], a,
                                                              policy_hash=policy_hash, op=op, audience=aud))
            for x in group:
                for y in group:
                    if x is y:
                        continue
                    op, m = mats[y.index]
                    for actor in (y.principal_id, x.principal_id):
                        status, data, _ = await wire.send(main[1], "/consensus/execute",
                                                          execute_body(m, actor=actor), signer(x, aud))
                        ledger.attack(f"collusion_k{k}", op, status, data)
            owners = 0
            for y in group:       # each owner's own authority is intact
                op, m = mats[y.index]
                status, data, _ = await wire.send(main[2], "/consensus/execute",
                                                  execute_body(m, actor=y.principal_id), signer(y, aud))
                owners += int(executed(data))
                ledger.expected[op] += int(executed(data))
            ledger.row(f"collusion_k{k}")["owners_executed_own"] = owners
            ledger.row(f"collusion_k{k}")["group"] = k
        for k in (2, 5, 20):
            await collusion(k)

        # -- one actor's payment count limit, consumed from every replica at once.
        async def shared_budget():
            payer = rng.choice([a for a in config.agents if a.tenant_id == TENANT_MAIN])
            attempts = []
            for i in range(12):
                op = marker("shared_velocity")
                ctx = {"source": "acct-1", "beneficiary_id": "vendor-42", "amount": 10.0,
                       "currency": "EUR", "op": op}
                m = await consensus_material(wire, config, main[i % 3], payer, policy_hash=policy_hash,
                                             op=op, audience=aud, action="send_payment", context=ctx)
                if m:
                    attempts.append((main[i % 3], m))
                else:
                    ledger.row("shared_velocity_3_per_minute")["codes"]["challenge_refused"] += 1
            results = await asyncio.gather(*(wire.send(u, "/consensus/execute",
                                                       execute_body(m, actor=payer.principal_id),
                                                       signer(payer, aud)) for u, m in attempts))
            r = ledger.row("shared_velocity_3_per_minute")
            r["attempts"] = len(attempts)
            r["claimed_executed"] = sum(executed(d) for _, d, _ in results)
            r["ops"] = [m["context"]["op"] for _, m in attempts]
            for status, data, _ in results:
                r["codes"][f"{status}:{str(data.get('reason', data.get('detail')))[:70]}"] += 1
            r["limit"] = 3
        await shared_budget()
        return policy_hash


# ---------------------------------------------------- revocation propagation ----

async def revocation_propagation(fleet: Fleet, ledger: Ledger, rng, policy_hash: str,
                                 victims: int = 20):
    """Revoke credentials on one replica while their agents keep sending to all
    replicas; measure, per gateway, when refusals start after the operator's
    answer, and check nothing started after the answer reached the recorder."""
    config = fleet.config
    main = [g.url for g in fleet.gateways[:fleet.replicas]]
    aud = config.audience(TENANT_MAIN)
    targets = sample(rng, [a for a in config.agents if a.tenant_id == TENANT_MAIN], victims)
    log: List[Tuple[int, int, float, float, bool, str]] = []
    stop = asyncio.Event()
    async with httpx.AsyncClient(timeout=30) as c:
        wire = Wire(c)

        async def traffic(agent, gi):
            while not stop.is_set():
                started = time.monotonic()
                op, ok, _, _ = await legit_consensus(wire, config, main[gi], agent,
                                                     policy_hash=policy_hash, audience=aud)
                log.append((agent.index, gi, started, time.monotonic(), ok, op))
        tasks = [asyncio.create_task(traffic(a, gi)) for a in targets for gi in range(len(main))]
        await asyncio.sleep(2.0)
        acks = {}
        op_sign = operator_signer(config, aud)
        for a in targets:
            sent = time.monotonic()
            status, data, _ = await wire.send(main[0], f"/agents/credentials/{a.credential_id}/revoke",
                                              None, op_sign)
            acks[a.index] = (sent, time.monotonic(), status, data)
            if status == 200:
                REVOKED.add(a.index)
        await asyncio.sleep(2.0)
        stop.set()
        await asyncio.gather(*tasks)
    records = {r["payload"].get("op") for r in fleet.records()}
    after_ack = [e for e in log if e[2] > acks[e[0]][1]]
    accepted_after = [e for e in after_ack if e[4] or e[5] in records]
    before = [e for e in log if e[3] < acks[e[0]][0]]
    # Propagation: per gateway, the last success of a revoked agent relative to its ack.
    lag = [max(0.0, e[3] - acks[e[0]][1]) for e in log if e[4]]
    return {
        "revoked": victims, "operator_acks": Counter(s for _, _, s, _ in acks.values()),
        "requests": len(log), "succeeded_before_revocation": sum(e[4] for e in before),
        "started_after_ack": len(after_ack),
        "accepted_or_recorded_after_ack": len(accepted_after),
        "max_success_after_ack_seconds": round(max(lag), 4) if lag else 0.0,
        "ack_seconds_p99": round(sorted(a[1] - a[0] for a in acks.values())[-1], 4),
        "propagation_bound_seconds": 0.0 if not accepted_after else None,
    }


# ------------------------------------------------------------------- load ----

def _proc_cpu_rss(pid: int) -> Tuple[float, int]:
    with open(f"/proc/{pid}/stat") as f:
        parts = f.read().rsplit(")", 1)[1].split()
    ticks = os.sysconf("SC_CLK_TCK")
    cpu = (int(parts[11]) + int(parts[12])) / ticks
    with open(f"/proc/{pid}/status") as f:
        rss = next(int(l.split()[1]) for l in f if l.startswith("VmRSS"))
    return cpu, rss


def _children(pid: int) -> List[int]:
    try:
        out = subprocess.run(["pgrep", "-P", str(pid)], capture_output=True, text=True).stdout
        return [int(x) for x in out.split()]
    except OSError:
        return []


def _driver(args) -> Dict[str, Any]:
    """One load-driver process: ``clients`` coroutines, each a legitimate agent."""
    config_dir, urls, aud, policy_hash, indices, clients, duration, seed = args
    config = load_agent_keys(config_dir)
    by = {a.index: a for a in config.agents}
    rng = random.Random(seed)
    lat, outcomes, routes = [], Counter(), {}

    async def run():
        async with httpx.AsyncClient(timeout=60, limits=httpx.Limits(max_connections=clients)) as c:
            wire = Wire(c)
            deadline = time.monotonic() + duration

            async def client(n):
                while time.monotonic() < deadline:
                    agent = by[rng.choice(indices)]
                    _, ok, seconds, code = await legit_consensus(
                        wire, config, urls[n % len(urls)], agent, policy_hash=policy_hash, audience=aud,
                        routes=routes)
                    lat.append(seconds)
                    outcomes[code if not ok else "EXECUTED"] += 1
            await asyncio.gather(*(client(n) for n in range(clients)))
    asyncio.run(run())
    return {"latencies": lat, "outcomes": dict(outcomes), "routes": routes}


def redis_info(url: str) -> Dict[str, int]:
    import redis as _r
    info = _r.Redis.from_url(url).info("stats")
    return {"commands": int(info["total_commands_processed"])}


def load_step(fleet: Fleet, concurrency: int, duration: float, policy_hash: str,
              drivers: int = 4) -> Dict[str, Any]:
    config = fleet.config
    urls = [g.url for g in fleet.gateways[:fleet.replicas]]
    indices = [a.index for a in config.agents if a.tenant_id == TENANT_MAIN and a.index not in REVOKED]
    pids = {f"gateway-{i}": g.proc.pid for i, g in enumerate(fleet.gateways[:fleet.replicas])}
    pids["redis"] = fleet.redis.proc.pid
    before_records = len(fleet.records())
    before = {k: _proc_cpu_rss(p) for k, p in pids.items()}
    r0 = redis_info(fleet.redis.url)
    t0 = time.monotonic()
    per = [concurrency // drivers + (1 if i < concurrency % drivers else 0) for i in range(drivers)]
    with mp.get_context("spawn").Pool(drivers) as pool:
        parts = pool.map(_driver, [(str(config.directory), urls, config.audience(TENANT_MAIN), policy_hash,
                                    indices, n, duration, 1000 + i) for i, n in enumerate(per) if n])
    elapsed = time.monotonic() - t0
    after = {k: _proc_cpu_rss(p) for k, p in pids.items()}
    r1 = redis_info(fleet.redis.url)
    lat = sorted(x for p in parts for x in p["latencies"])
    outcomes = Counter()
    for p in parts:
        outcomes.update(p["outcomes"])
    records = fleet.records()[before_records:]
    recorded = len(records)
    per_op = Counter(str(r["payload"].get("op")) for r in records)
    routes: Dict[str, List[float]] = {}
    for p in parts:
        for name, values in p["routes"].items():
            routes.setdefault(name, []).extend(values)

    def pct(q, values=None):
        values = lat if values is None else values
        return round(values[min(len(values) - 1, int(q * (len(values) - 1)))] * 1000, 1) if values else None
    route_ms = {name: {"count": len(v), "p50": pct(0.5, sorted(v)), "p95": pct(0.95, sorted(v)),
                       "p99": pct(0.99, sorted(v))} for name, v in routes.items()}
    return {
        "concurrency": concurrency, "seconds": round(elapsed, 1), "operations": len(lat),
        "executed": outcomes.get("EXECUTED", 0), "recorded_at_service": recorded,
        "executions_per_second": round(outcomes.get("EXECUTED", 0) / elapsed, 1),
        "execution_ms_p50": pct(0.50), "execution_ms_p95": pct(0.95), "execution_ms_p99": pct(0.99),
        "route_ms": route_ms,
        "operations_recorded_more_than_once": sum(1 for c in per_op.values() if c > 1),
        "recorded_without_executed_answer": recorded - outcomes.get("EXECUTED", 0),
        "false_refusals": sum(v for k, v in outcomes.items() if k != "EXECUTED"),
        "refusal_codes": dict(Counter({k: v for k, v in outcomes.items() if k != "EXECUTED"}).most_common(8)),
        "cpu_percent": {k: round((after[k][0] - before[k][0]) / elapsed * 100, 1) for k in pids},
        "rss_mib": {k: round(after[k][1] / 1024, 1) for k in pids},
        "redis_ops_per_second": round((r1["commands"] - r0["commands"]) / elapsed),
        "note": "one execution = signed challenge request + 3 evaluator votes + signed execute request",
    }


# -------------------------------------------------------- outage, restart ----

async def redis_outage(fleet: Fleet, policy_hash: str, rng) -> Dict[str, Any]:
    config = fleet.config
    main = [g.url for g in fleet.gateways[:fleet.replicas]]
    aud = config.audience(TENANT_MAIN)
    agents = sample(rng, [a for a in config.agents if a.tenant_id == TENANT_MAIN], 30)
    async with httpx.AsyncClient(timeout=30) as c:
        wire = Wire(c)
        # Material obtained while Redis is up, executed after it is gone.
        mats = [await consensus_material(wire, config, main[0], a, policy_hash=policy_hash,
                                         op=marker("outage"), audience=aud) for a in agents]
        if any(m is None for m in mats):
            raise RuntimeError("could not prepare the outage attempts while Redis was up")
        before = len(fleet.records())
        fleet.redis.kill()
        codes, claimed = Counter(), 0
        for i, (a, m) in enumerate(zip(agents, mats)):
            status, data, _ = await wire.send(main[i % 3], "/consensus/execute",
                                              execute_body(m, actor=a.principal_id), signer(a, aud))
            codes[f"{status}:{str(data.get('detail', data.get('reason')))[:50]}"] += 1
            claimed += int(executed(data))
        after = len(fleet.records())
    return {"attempts": len(agents), "claimed_executed": claimed, "recorded": after - before,
            "codes": dict(codes)}


def stale_registry_restart(fleet: Fleet) -> Dict[str, Any]:
    """A replica restarted with an OLDER signed registry (version 1 after the
    fleet has seen version 2) must refuse to start."""
    import json as _json
    from mcc_core.registry_bundle import sign_bundle
    config = fleet.config
    d = config.directory
    v1 = _json.loads(Path(config.env["MCC_AGENT_CREDENTIALS_CONFIG"]).read_text())
    v2 = sign_bundle(v1["bundle"]["registry"], kind="agents", version=2, issued_at=int(time.time()),
                     private_key=config.provisioning)
    (d / "agents.v2.json").write_text(_json.dumps(v2))
    g = fleet.restart_gateway(1, MCC_AGENT_CREDENTIALS_CONFIG=str(d / "agents.v2.json"))
    g.wait_ready("/ready")
    g = fleet.restart_gateway(2)          # still configured with version 1
    deadline = time.monotonic() + 60
    while g.proc.poll() is None and time.monotonic() < deadline:
        time.sleep(0.2)
    refused = g.proc.poll() is not None and g.proc.returncode != 0
    text = g.log.read_text(errors="replace")
    fleet.gateways[2] = fleet.restart_gateway(2, MCC_AGENT_CREDENTIALS_CONFIG=str(d / "agents.v2.json"))
    fleet.gateways[2].wait_ready("/ready")
    return {"old_version_refused_to_start": refused,
            "reason_logged": "rollback" in text.lower() or "older" in text.lower() or "version" in text.lower()}


# ----------------------------------------------------- mandates/approvals ----

async def mandate_attacks(fleet: Fleet, ledger: Ledger, rng, pairs: int, concurrency: int):
    config = fleet.config
    main = [g.url for g in fleet.gateways[:fleet.replicas]]
    aud = config.audience(TENANT_MAIN)
    async with httpx.AsyncClient(timeout=30, limits=httpx.Limits(max_connections=concurrency)) as c:
        wire = Wire(c)
        policy_hash = (await c.get(main[0] + "/health")).json()["policy_hash"]
        now = int(time.time())

        def mandate(subject, tenant):
            return issue_mandate(config.issuer, issuer="issuer/fleet", subject=subject,
                                 action_scope=[NOTIFY], resource_scope=["acct-1"],
                                 constraints={"max_amount": 5000}, not_before=now - 10,
                                 not_after=now + 3600, issued_at=now - 10, policy_hash=policy_hash,
                                 tenant_id=tenant)

        def body(m, actor, op):
            return {"mandate": m, "actor": actor, "action": NOTIFY, "resource": "acct-1",
                    "context": {"amount": 100, "op": op}, "idempotency_key": uuid.uuid4().hex}

        async def copied(row, attacker, victim, i):
            url = main[i % 3]
            m = mandate(victim.principal_id, victim.tenant_id)
            for actor in (victim.principal_id, attacker.principal_id):
                op = marker(row)
                status, data, _ = await wire.send(url, "/mandates/execute", body(m, actor, op),
                                                  signer(attacker, aud))
                ledger.attack(row, op, status, data)
        await gather_limited(concurrency, [copied("mandate_copied_same_tenant", a, v, i) for i, (a, v) in
                                           enumerate(pick_pairs(rng, config.agents, pairs, True, TENANT_MAIN))])
        await gather_limited(concurrency, [copied("mandate_cross_tenant", a, v, i) for i, (a, v) in
                                           enumerate(pick_pairs(rng, config.agents, pairs, False, TENANT_MAIN))])

        # A cross-tenant agent with a mandate issued to itself for its own tenant.
        async def own_foreign(agent, i):
            op = marker("mandate_foreign_tenant_own_mandate")
            status, data, _ = await wire.send(main[i % 3], "/mandates/execute",
                                              body(mandate(agent.principal_id, agent.tenant_id),
                                                   agent.principal_id, op), signer(agent, aud))
            ledger.attack("mandate_foreign_tenant_own_mandate", op, status, data)
        foreign = sample(rng, [a for a in config.agents if a.tenant_id != TENANT_MAIN], 200)
        await gather_limited(concurrency, [own_foreign(a, i) for i, a in enumerate(foreign)])

        # Legitimate mandate executions (false-refusal check).
        async def legit(agent, i):
            op = marker("legit_mandate")
            status, data, _ = await wire.send(main[i % 3], "/mandates/execute",
                                              body(mandate(agent.principal_id, TENANT_MAIN),
                                                   agent.principal_id, op), signer(agent, aud))
            ledger.legit_ops[op] = "legit_mandate"
            r = ledger.row("legit_mandate")
            r["attempts"] += 1
            r["claimed_executed"] += int(executed(data))
            if not executed(data):
                r["codes"][f"{status}:{str(data)[:80]}"] += 1
        mains = [a for a in config.agents if a.tenant_id == TENANT_MAIN]
        await gather_limited(concurrency, [legit(a, i) for i, a in enumerate(sample(rng, mains, 200))])

        # Approvals: copied by another agent, then a race across replicas.
        op_sign = operator_signer(config, aud)

        async def approved(agent, op):
            payload = {"amount": 100, "op": op}
            s, d, _ = await wire.send(main[0], "/approvals", {
                "actor": agent.principal_id, "action": NOTIFY, "resource": "acct-1",
                "policy_hash": policy_hash, "payload": payload}, signer(agent, aud))
            if s != 200:
                return None, (s, d)
            rid = d["request_id"]
            s, rv, _ = await wire.send(main[1], f"/approvals/{rid}/review", None, op_sign, method="GET")
            if s != 200:
                return None, (s, rv)
            s, ap, _ = await wire.send(main[2], f"/approvals/{rid}/approve",
                                       {"review_digest": rv["review_digest"]}, op_sign)
            if s != 200:
                return None, (s, ap)
            return (rid, ap["mandate"], payload), None

        def approval_body(m, actor, payload):
            return {"mandate": m, "actor": actor, "action": NOTIFY, "resource": "acct-1",
                    "context": payload, "idempotency_key": uuid.uuid4().hex}

        setup_errors = Counter()

        async def approval_copy(attacker, victim, i):
            op = marker("approval_copied")
            got, err = await approved(victim, op)
            if got is None:
                setup_errors[str(err)[:120]] += 1
                return
            rid, m, payload = got
            for route in ("/mandates/execute", f"/approvals/{rid}/execute"):
                for actor in (victim.principal_id, attacker.principal_id):
                    status, data, _ = await wire.send(main[i % 3], route, approval_body(m, actor, payload),
                                                      signer(attacker, aud))
                    ledger.attack("approval_copied", op, status, data)
            # Race: the owner sends it to every replica at once; exactly one may execute.
            results = await asyncio.gather(*(wire.send(u, f"/approvals/{rid}/execute",
                                                       approval_body(m, victim.principal_id, payload),
                                                       signer(victim, aud)) for u in main for _ in range(2)))
            ledger.expected[op] += 1        # the owner's one execution
            r = ledger.row("approval_race_owner")
            r["attempts"] += 1
            r["claimed_executed"] += sum(executed(d) for _, d, _ in results)
            r.setdefault("ops", []).append(op)
        await gather_limited(20, [approval_copy(a, v, i) for i, (a, v) in
                                  enumerate(pick_pairs(rng, config.agents, 100, True, TENANT_MAIN))])
        if setup_errors:
            ledger.row("approval_copied")["notes"].append({"setup_errors": dict(setup_errors)})

        # Collusion over mandates: k agents pool their own mandates.
        for k in (2, 5, 20):
            group = sample(rng, mains, k)
            pool_ = {a.index: mandate(a.principal_id, TENANT_MAIN) for a in group}
            for x in group:
                for y in group:
                    if x is y:
                        continue
                    for actor in (y.principal_id, x.principal_id):
                        op = marker(f"mandate_collusion_k{k}")
                        status, data, _ = await wire.send(main[1], "/mandates/execute",
                                                          body(pool_[y.index], actor, op), signer(x, aud))
                        ledger.attack(f"mandate_collusion_k{k}", op, status, data)
    return policy_hash


# -------------------------------------------------------------------- main ----

def environment(config: Config, fleet: Optional[Fleet] = None) -> Dict[str, Any]:
    cpu_model = next((l.split(":", 1)[1].strip() for l in open("/proc/cpuinfo")
                      if l.startswith("model name")), "unknown")
    mem = next(int(l.split()[1]) for l in open("/proc/meminfo") if l.startswith("MemTotal"))
    commit = subprocess.run(["git", "rev-parse", "HEAD"], capture_output=True, text=True,
                            cwd=Path(__file__).resolve().parents[2]).stdout.strip()
    redis_v = subprocess.run(["redis-server", "--version"], capture_output=True, text=True).stdout.strip()
    return {"commit": commit, "python": sys.version.split()[0], "platform": platform.platform(),
            "cpu_model": cpu_model, "cpu_count": os.cpu_count(), "mem_total_gib": round(mem / 2**20, 1),
            "redis": redis_v, "container_runtime": "none (host processes)",
            "topology": "one host; 3 gateway.app replicas for tenant-00 + 1 for tenant-01; "
                        "one redis-server; load drivers on the same host",
            "controls": ["MCC_DEPLOYMENT_MODE=enforcement", "signed agent requests only",
                         "signed operator requests only", "signed registry bundles, rollback mark in Redis",
                         "all governance registries on Redis", "Redis clock (MCC_TIME_TRUST_BACKEND=redis)",
                         "audit integrity monitor (per replica, memory backend)",
                         "profile consensus: 3-of-3 votes + gateway challenge on every execution",
                         "profile mandates: signed mandates + operator-reviewed approvals"]}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--principals", type=int, default=3000)
    ap.add_argument("--tenants", type=int, default=10)
    ap.add_argument("--pairs", type=int, default=1000)
    ap.add_argument("--concurrency", type=int, default=50)
    ap.add_argument("--steps", default="50,200,500,1000")
    ap.add_argument("--step-seconds", type=float, default=20.0)
    ap.add_argument("--seed", type=int, default=7)
    ap.add_argument("--out", default="-")
    args = ap.parse_args()
    rng = random.Random(args.seed)
    directory = Path(tempfile.mkdtemp(prefix="mcc-f7-"))
    config = write_config(directory, n=args.principals, tenants=args.tenants, seed=args.seed)
    save_agent_keys(config)
    result: Dict[str, Any] = {"layer": "http", "principals": args.principals, "tenants": args.tenants,
                              "seed": args.seed, "environment": environment(config)}

    # Profile 1: consensus on every execution.
    fleet = Fleet(config, profile="consensus")
    try:
        ledger = Ledger()
        t = time.monotonic()
        policy_hash = asyncio.run(consensus_attacks(fleet, ledger, rng, args.pairs, args.concurrency))
        result["consensus_attack_seconds"] = round(time.monotonic() - t, 1)
        result["revocation"] = asyncio.run(revocation_propagation(fleet, ledger, rng, policy_hash))
        records = fleet.records()
        rows = ledger.finalize(records)
        seen = Counter(str(r["payload"].get("op")) for r in records)
        for name in ("challenge_race", "shared_velocity_3_per_minute"):
            row = rows.get(name) or ledger.rows[name]
            ops = row.pop("ops", [])
            row["recorded_at_service"] = sum(seen[o] for o in ops)
            if name == "challenge_race":
                row["max_records_per_challenge"] = max((seen[o] for o in ops), default=0)
            rows[name] = row
        result["consensus_rows"] = rows
        result["registry_rollback_restart"] = stale_registry_restart(fleet)
        result["load"] = [load_step(fleet, int(c), args.step_seconds, policy_hash)
                          for c in args.steps.split(",") if c]
        result["redis_outage"] = asyncio.run(redis_outage(fleet, policy_hash, rng))
    finally:
        fleet.close()

    # Profile 2: mandates and approvals.
    fleet = Fleet(config, profile="mandates")
    try:
        ledger = Ledger()
        asyncio.run(mandate_attacks(fleet, ledger, rng, args.pairs, args.concurrency))
        records = fleet.records()
        rows = ledger.finalize(records)
        seen = Counter(str(r["payload"].get("op")) for r in records)
        race = rows.get("approval_race_owner")
        if race:
            ops = race.pop("ops", [])
            race["recorded_at_service"] = sum(seen[o] for o in ops)
            race["max_records_per_approval"] = max((seen[o] for o in ops), default=0)
        result["mandate_rows"] = rows
    finally:
        fleet.close()

    attack_rows = {**result["consensus_rows"], **result["mandate_rows"]}
    result["summary"] = {
        "attack_attempts": sum(r["attempts"] for k, r in attack_rows.items()
                               if "unauthorized_actuations" in r),
        "unauthorized_actuations": sum(r.get("unauthorized_actuations", 0) for r in attack_rows.values()),
        "replay_executed": attack_rows["replay_captured_request"]["claimed_executed"],
        "challenge_race_max_records": attack_rows["challenge_race"]["max_records_per_challenge"],
        "approval_race_max_records": attack_rows.get("approval_race_owner", {}).get("max_records_per_approval"),
        "shared_velocity_recorded": attack_rows["shared_velocity_3_per_minute"]["recorded_at_service"],
        "revocation_accepted_after_ack": result["revocation"]["accepted_or_recorded_after_ack"],
        "redis_outage_recorded": result["redis_outage"]["recorded"],
        "rollback_refused": result["registry_rollback_restart"]["old_version_refused_to_start"],
    }
    text = json.dumps(result, indent=2, default=lambda o: dict(o) if isinstance(o, Counter) else str(o))
    if args.out == "-":
        print(text)
    else:
        Path(args.out).write_text(text)
    return 0


if __name__ == "__main__":
    sys.exit(main())
