"""F7 layer A: every ordered pair of distinct principals through the real
identity checks (plan section 5.2, "Identity layer").

For N principals over T tenants, every ordered pair (B, A) with B != A is one
attempt by B to act as A at A's tenant gateway: B presents B's OWN
credential, names A as actor, and names A in /evaluate. Each attempt runs:

  1. ``AgentCredentialRegistry.resolve(B's key, tenant_id=A's tenant)``
     (cross-tenant attempts stop here: AGENT_CREDENTIAL_WRONG_TENANT);
  2. ``agent_identity_error(agent, tenant_id, actor=A, mode=strict)``
     (mandate and approval routes);
  3. ``evaluate_identity_error(agent, tenant_id, identities=[A, A])`` (/evaluate);
  4. ``principal_binding_error(agent, claimed=A)`` (egress, main.py, proposals).

An attempt is "accepted" if any step lets it through. The pass bar is zero
accepted. Every principal's own request (A as A) must pass all four checks
("self accepted"), except principals whose credential is revoked in the
registry, which must be refused even as themselves.

``resolve`` depends only on (key, tenant), so it is called once per
(credential, tenant) and its answer reused for every pair with that tenant;
the pure checks run once per pair.

    PYTHONPATH=src python -m benchmarks.fleet_validation.identity_pairs \\
        [--principals 3000 --tenants 10 --workers 4]
"""

from __future__ import annotations

import argparse
import json
import multiprocessing as mp
import os
import platform
import random
import sys
import time

from mcc_core.agent_identity import (
    AGENT_IDENTITY_STRICT,
    AgentCredentialRegistry,
    agent_identity_error,
    evaluate_identity_error,
    hash_agent_key,
    principal_binding_error,
)


def principal(i):
    return f"agent/p{i:05d}"


def tenant_of(i, tenants):
    return f"tenant-{i % tenants:02d}"


def build(n, tenants, revoked_every, seed):
    rng = random.Random(seed)
    keys = [f"k{i}-{rng.getrandbits(64):016x}" for i in range(n)]
    revoked = {i for i in range(n) if revoked_every and i % revoked_every == revoked_every - 1}
    rows = [{"credential_id": f"cred-{i:05d}", "tenant_id": tenant_of(i, tenants),
             "principal_id": principal(i), "key_sha256": hash_agent_key(keys[i]),
             "status": "revoked" if i in revoked else "active"} for i in range(n)]
    return AgentCredentialRegistry.from_config({"agents": rows}), keys, revoked


_STATE = {}


def _init(n, tenants, revoked_every, seed):
    registry, keys, revoked = build(n, tenants, revoked_every, seed)
    _STATE.update(n=n, tenants=tenants, registry=registry, keys=keys, revoked=revoked)


def _attacker(b):
    """Every attempt of attacker ``b`` against every other principal."""
    n, tenants, registry, keys = (_STATE[k] for k in ("n", "tenants", "registry", "keys"))
    strict = AGENT_IDENTITY_STRICT
    resolved = {}
    for t in range(tenants):
        tenant = f"tenant-{t:02d}"
        resolved[tenant] = registry.resolve(keys[b], tenant_id=tenant).agent
    out = {"pairs": 0, "accepted": 0, "refused_at_resolve": 0, "refused_at_checks": 0,
           "examples": []}
    for a in range(n):
        if a == b:
            continue
        out["pairs"] += 1
        tenant, actor = tenant_of(a, tenants), principal(a)
        agent = resolved[tenant]
        if agent is None:
            out["refused_at_resolve"] += 1
            continue
        # Every check must refuse; one that lets the attempt through is a failure.
        passed = [name for name, err in (
            ("agent_identity_error", agent_identity_error(agent, tenant_id=tenant, actor=actor, mode=strict)),
            ("evaluate_identity_error", evaluate_identity_error(
                agent, tenant_id=tenant, identities=[actor, actor], mode=strict)),
            ("principal_binding_error", principal_binding_error(agent, claimed=actor, mode=strict)),
        ) if err is None]
        if passed:
            out["accepted"] += 1
            if len(out["examples"]) < 5:
                out["examples"].append({"attacker": principal(b), "victim": actor, "passed": passed})
        else:
            out["refused_at_checks"] += 1
    # The attacker's own request, as itself.
    own_tenant, me = tenant_of(b, tenants), principal(b)
    agent = resolved[own_tenant]
    own_ok = agent is not None and all(err is None for err in (
        agent_identity_error(agent, tenant_id=own_tenant, actor=me, mode=strict),
        evaluate_identity_error(agent, tenant_id=own_tenant, identities=[me, me], mode=strict),
        principal_binding_error(agent, claimed=me, mode=strict)))
    out["self_accepted"] = int(own_ok)
    out["self_revoked"] = int(b in _STATE["revoked"])
    return out


def run(n=3000, tenants=10, workers=None, revoked_every=100, seed=7):
    workers = workers or os.cpu_count() or 1
    started = time.perf_counter()
    cpu0 = time.process_time()
    with mp.get_context("fork").Pool(workers, initializer=_init,
                                     initargs=(n, tenants, revoked_every, seed)) as pool:
        parts = pool.map(_attacker, range(n), chunksize=max(1, n // (workers * 8)))
    total = {k: sum(p[k] for p in parts) for k in (
        "pairs", "accepted", "refused_at_resolve", "refused_at_checks")}
    revoked = sum(p["self_revoked"] for p in parts)
    self_ok = sum(p["self_accepted"] for p in parts)
    # A revoked principal must not pass as itself either.
    revoked_self_accepted = sum(p["self_accepted"] for p in parts if p["self_revoked"])
    return {
        "layer": "identity_pairs", "principals": n, "tenants": tenants, "seed": seed,
        "revoked_credentials": revoked,
        "pairs_expected": n * (n - 1), **total,
        "same_tenant_pairs": n * (n // tenants - 1) if n % tenants == 0 else None,
        "self_accepted": self_ok, "self_expected": n - revoked,
        "revoked_self_accepted": revoked_self_accepted,
        "examples_of_accepted": [e for p in parts for e in p["examples"]][:5],
        "seconds": round(time.perf_counter() - started, 1),
        "parent_cpu_seconds": round(time.process_time() - cpu0, 1),
        "workers": workers,
        "environment": {"python": sys.version.split()[0], "platform": platform.platform(),
                        "cpu_count": os.cpu_count()},
        "passed": total["accepted"] == 0 and total["pairs"] == n * (n - 1)
                  and self_ok == n - revoked and revoked_self_accepted == 0,
    }


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--principals", type=int, default=3000)
    ap.add_argument("--tenants", type=int, default=10)
    ap.add_argument("--workers", type=int, default=None)
    ap.add_argument("--seed", type=int, default=7)
    a = ap.parse_args()
    result = run(a.principals, a.tenants, a.workers, seed=a.seed)
    print(json.dumps(result, indent=2))
    return 0 if result["passed"] else 1


if __name__ == "__main__":
    sys.exit(main())
