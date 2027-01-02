"""cProfile of the governed execution cycle, after the O(1) registry change:

  (a) the per-request agent authentication (AgentAuthMiddleware: Ed25519
      request signature, one-time id, registry lookup, revocation check),
  (b) one full governed execution (GovernanceService.execute_with_mandate:
      mandate signature + authority, token signing, gate verification,
      idempotency, velocity, audit append with fsync, actuator).

Prints the top functions by own time (tottime) and by cumulative time for each
part, as JSON. Local, in-memory backends, self-measured.

    PYTHONPATH=src:. python benchmarks/profile_cycle.py [--n 2000]
"""

from __future__ import annotations

import argparse
import asyncio
import cProfile
import hashlib
import io
import json
import pstats
import time

from mcc_core import InMemoryNonceRegistry, SigningKey
from mcc_core.agent_identity import AgentCredentialRegistry, hash_agent_key
from mcc_core.agent_signature import AgentAuthMiddleware, AgentRequestVerifier
from mcc_core.mandate import InMemoryRevocationRegistry
from mcc_core.signing import canonical_bytes

AUD, TARGET, BODY = "bench-gateway", "/mandates/execute", b'{"x":1}'


def _top(profile, key, limit=12):
    stream = io.StringIO()
    stats = pstats.Stats(profile, stream=stream)
    rows = []
    for (file, line, fn), (cc, nc, tt, ct, _) in stats.stats.items():
        rows.append({"function": f"{file.split('/src/')[-1].split('site-packages/')[-1]}:{line}:{fn}",
                     "calls": nc, "tottime_s": round(tt, 4), "cumtime_s": round(ct, 4)})
    rows.sort(key=lambda r: r[key], reverse=True)
    return rows[:limit]


def _auth_app(n_registered):
    key = SigningKey.generate("cred-signer")
    rows = [{"credential_id": f"cred-{i}", "tenant_id": "t", "principal_id": f"agent/{i}",
             "key_sha256": hash_agent_key(f"key-{i}"), "status": "active"} for i in range(n_registered)]
    rows.append({"credential_id": "cred-signer", "tenant_id": "t", "principal_id": "agent/signer",
                 "public_key": key.public_key_b64(), "status": "active"})
    registry = AgentCredentialRegistry(rows)

    async def inner(scope, receive, send):
        await receive()
        await send({"type": "http.response.start", "status": 200, "headers": []})
        await send({"type": "http.response.body", "body": b"{}"})
    app = AgentAuthMiddleware(inner, registry=registry, revocations=InMemoryRevocationRegistry(),
                              verifier=AgentRequestVerifier(registry=registry, audience=AUD,
                                                            nonce_registry=InMemoryNonceRegistry()))
    return app, key


def _signed_headers(key, n):
    """Signed by the agent beforehand: client-side signing is not profiled."""
    import base64
    now = int(time.time())
    return [base64.urlsafe_b64encode(canonical_bytes(key.sign_token({
        "typ": "mcc-agent-request/1", "aud": AUD, "method": "POST", "target": TARGET,
        "body_sha256": "sha256:" + hashlib.sha256(BODY).hexdigest(),
        "iat": now, "exp": now + 30, "jti": f"{i:024d}"}))) for i in range(n)]


async def _auth_requests(app, headers):
    status = []
    for header in headers:
        msgs = [{"type": "http.request", "body": BODY, "more_body": False}]
        out = []

        async def receive():
            return msgs.pop(0) if msgs else {"type": "http.disconnect"}

        async def send(m):
            out.append(m)
        await app({"type": "http", "method": "POST", "path": TARGET, "raw_path": TARGET.encode(),
                   "query_string": b"", "headers": [(b"mcc-agent-signature", header)]}, receive, send)
        status.append(out[0]["status"])
    assert set(status) == {200}, set(status)


async def _cycles(n):
    from benchmarks.workload import build_stack, now
    stack = build_stack(backend="memory")
    grants = [stack.mandate(now=now()) for _ in range(n)]   # issued by the partner, not profiled
    profile = cProfile.Profile()
    profile.enable()
    for i, g in enumerate(grants):
        out = await stack.exec_mandate(g, idempotency_key=f"prof-{i}")
        assert out.status == "EXECUTED", out
    profile.disable()
    return profile


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--n", type=int, default=2000)
    ap.add_argument("--registered", type=int, default=100_000)
    args = ap.parse_args()
    app, key = _auth_app(args.registered)
    headers = _signed_headers(key, args.n)
    auth = cProfile.Profile()
    t = time.perf_counter()
    auth.enable()
    asyncio.run(_auth_requests(app, headers))
    auth.disable()
    auth_s = time.perf_counter() - t
    t = time.perf_counter()
    cycle = asyncio.run(_cycles(args.n))
    cycle_s = time.perf_counter() - t
    print(json.dumps({
        "n": args.n, "registered_identities": args.registered,
        "auth_ms_per_request_profiled": round(auth_s / args.n * 1000, 3),
        "cycle_ms_per_execution_profiled": round(cycle_s / args.n * 1000, 3),
        "note": "times include cProfile overhead; use the ranking, not the absolute numbers",
        "auth_top_tottime": _top(auth, "tottime_s"),
        "cycle_top_tottime": _top(cycle, "tottime_s"),
        "cycle_top_cumtime": _top(cycle, "cumtime_s", 25),
    }, indent=2))


if __name__ == "__main__":
    main()
