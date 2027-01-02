"""BEFORE/AFTER benchmark of the per-request identity lookups of
``AgentCredentialRegistry`` (has_credential, is_registered_principal,
authenticate, resolve) at 10k / 100k / 1M registered identities.

BEFORE = the pre-change algorithms (a full scan of the entries), reproduced
here verbatim against the same registry object. AFTER = the registry's own
methods. Local, in-process, no network. Reports p50/p95/p99 (microseconds),
CPU per call and the memory of the registry and of its indexes.

    PYTHONPATH=src python benchmarks/registry_lookup.py [--sizes 10000,100000,1000000]

Results vary by machine; the committed JSON records one run with its
environment. Self-measured, not an independent benchmark.
"""

from __future__ import annotations

import argparse
import gc
import json
import os
import platform
import random
import secrets
import statistics
import sys
import time
import tracemalloc

from mcc_core.agent_identity import AgentCredentialRegistry, hash_agent_key

TENANTS = 16


def entries(n):
    for i in range(n):
        yield {"credential_id": f"cred-{i}", "tenant_id": f"tenant-{i % TENANTS}",
               "principal_id": f"agent/{i}", "key_sha256": hash_agent_key(f"key-{i}"),
               "status": "revoked" if i % 10 == 0 else "active"}


# ---- BEFORE: the algorithms this change replaced (verbatim logic) ---------

def before_has_credential(reg, cid):
    return any(e.credential_id == cid for e in reg._entries())


def before_is_registered_principal(reg, principal, tenant):
    return any(e.principal_id == principal and e.tenant_id == tenant for e in reg._entries())


def before_authenticate(reg, key):
    digest = hash_agent_key(key)
    entry = None
    for known, candidate in reg._by_hash.items():
        if secrets.compare_digest(known, digest):
            entry = candidate
    return entry


def before_resolve(reg, key, tenant):
    entry = before_authenticate(reg, key)
    return entry if entry is not None and entry.active and entry.tenant_id == tenant else None


def _pct(sorted_ns, p):
    return sorted_ns[min(len(sorted_ns) - 1, int(round(p / 100 * (len(sorted_ns) - 1))))] / 1000


def _measure(fn, args_list):
    gc.collect()
    samples = []
    cpu0 = time.process_time()
    for args in args_list:
        t = time.perf_counter_ns()
        fn(*args)
        samples.append(time.perf_counter_ns() - t)
    cpu = time.process_time() - cpu0
    samples.sort()
    return {"samples": len(samples), "p50_us": _pct(samples, 50), "p95_us": _pct(samples, 95),
            "p99_us": _pct(samples, 99), "max_us": samples[-1] / 1000,
            "cpu_us_per_call": cpu / len(samples) * 1e6}


def _args(rng, n, count, kind):
    out = []
    for j in range(count):
        i = rng.randrange(n) if j % 10 else n + j          # 10% unknown identities
        tenant = f"tenant-{i % TENANTS}"
        out.append({"cid": (f"cred-{i}",), "principal": (f"agent/{i}", tenant),
                    "key": (f"key-{i}",), "resolve": (f"key-{i}", tenant)}[kind])
    return out


def run_size(n, rng, after_samples, before_budget_s):
    gc.collect()
    tracemalloc.start()
    t0 = time.perf_counter()
    reg = AgentCredentialRegistry(list(entries(n)))
    load_s = time.perf_counter() - t0
    registry_bytes = tracemalloc.get_traced_memory()[0]
    tracemalloc.stop()
    index_bytes = _index_bytes(reg)

    methods = {
        "has_credential": ("cid", reg.has_credential, lambda c: before_has_credential(reg, c)),
        "is_registered_principal": (
            "principal", lambda p, t: reg.is_registered_principal(p, tenant_id=t),
            lambda p, t: before_is_registered_principal(reg, p, t)),
        "authenticate": ("key", reg.authenticate, lambda k: before_authenticate(reg, k)),
        "resolve": ("resolve", lambda k, t: reg.resolve(k, tenant_id=t),
                    lambda k, t: before_resolve(reg, k, t)),
    }
    result = {"n": n, "load_seconds": round(load_s, 3), "registry_bytes": registry_bytes,
              "index_bytes": index_bytes, "methods": {}}
    for name, (kind, after, before) in methods.items():
        a = _measure(after, _args(rng, n, after_samples, kind))
        # BEFORE is O(n) per call: cap its sample count by a time budget.
        probe = _measure(before, _args(rng, n, 3, kind))
        count = max(21, min(after_samples, int(before_budget_s / max(probe["p50_us"] / 1e6, 1e-7))))
        b = _measure(before, _args(rng, n, count, kind))
        result["methods"][name] = {"before": b, "after": a,
                                   "p99_speedup": round(b["p99_us"] / max(a["p99_us"], 1e-3), 1)}
        print(json.dumps({"n": n, "method": name, "before_p99_us": b["p99_us"],
                          "after_p99_us": a["p99_us"]}), file=sys.stderr, flush=True)
    del reg
    return result


def _index_bytes(reg):
    """Memory the O(1) indexes add, measured by rebuilding them under tracemalloc."""
    gc.collect()
    tracemalloc.start()
    ids = frozenset(e.credential_id for e in reg._entries())
    pairs = frozenset((e.tenant_id, e.principal_id) for e in reg._entries())
    size = tracemalloc.get_traced_memory()[0]
    tracemalloc.stop()
    del ids, pairs
    return size


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--sizes", default="10000,100000,1000000")
    ap.add_argument("--after-samples", type=int, default=100_000)
    ap.add_argument("--before-budget-seconds", type=float, default=20.0)
    ap.add_argument("--seed", type=int, default=198)
    args = ap.parse_args()
    rng = random.Random(args.seed)
    out = {
        "benchmark": "registry_lookup", "seed": args.seed,
        "environment": {"python": sys.version.split()[0], "platform": platform.platform(),
                        "cpu_count": os.cpu_count()},
        "note": "local, single process, self-measured; BEFORE = full-scan algorithms replaced by this change",
        "results": [run_size(int(n), rng, args.after_samples, args.before_budget_seconds)
                    for n in args.sizes.split(",")],
    }
    with open("/proc/self/status") as f:
        out["environment"]["peak_rss_kib"] = next(
            int(line.split()[1]) for line in f if line.startswith("VmHWM"))
    print(json.dumps(out, indent=2))


if __name__ == "__main__":
    main()
