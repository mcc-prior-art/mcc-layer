# Registry lookup performance (O(1) identity checks)

Status: implemented (2027-01-02). Self-measured on one 4-CPU host, Python 3.13.
Not an independent benchmark. Raw results are in `benchmarks/results/`.

## Problem

`docs/MILLION_IDENTITY_BENCHMARK.md` (PR #197) measured the registry
membership check growing linearly: about 0.6 ms with 10k identities and about
60 ms with 1M. The cause was in `AgentCredentialRegistry`: four checks that run
on agent requests each walked every entry.

| Method | Used by | Before |
|---|---|---|
| `has_credential` | operator revocation route | scan of all entries |
| `is_registered_principal` | `/evaluate` identity rule (F1) | scan of all entries |
| `authenticate` | bearer agents, multi-tenant surfaces | compare against every stored hash |
| `resolve` | bearer agents on tenant mounts | compare against every stored hash |

## Change

The registry builds its indexes once, in the constructor:

- `frozenset` of credential ids;
- `frozenset` of (tenant, principal) pairs;
- the precomputed list of principals registered in several tenants;
- the existing dict from key hash to entry.

All four checks are now one dict or set lookup, with expected O(1) cost.
`_by_hash` and `_signers` become read-only (`MappingProxyType`) once loading
finishes.

## Security guarantees (unchanged)

| Guarantee | How it holds |
|---|---|
| Tenant isolation | `resolve` still refuses a key of another tenant (`WRONG_TENANT`). `is_registered_principal` looks up the exact (tenant, principal) pair. |
| Revocation | A registry status of `revoked` is still refused. The shared online revocation list is still asked on every request (uncached), and again immediately before dispatch (F2). Neither is touched by this change. |
| Duplicate detection | Duplicate credential id, key hash or public key still refuses the whole registry at load, including a duplicate in the last row (test). |
| Fail-closed | A missing, empty or non-string key or principal is still a refusal. Nothing that was refused before is accepted now. |
| No stale grants | A registry version is one immutable object. A refused entry raises and no object exists. A new signed version is a new object built at service start (rollback refused by the bundle high-water mark, F2), so it shares no state with the old one. There is no in-place reload that a concurrent request could see half-applied. |

### Replacing the `compare_digest` loop

Before, `authenticate`/`resolve` hashed the presented key and compared the
digest with **every** stored hash using `secrets.compare_digest`. Now the digest
is looked up in the dict keyed by stored hashes. This is safe for three reasons:

1. **What is compared is a digest, not the secret.** The stored values are
   SHA-256 digests of high-entropy agent keys. The attacker chooses the
   presented key, so they also choose the digest being looked up. Timing of a
   dict lookup can at most hint how far the attacker's own digest matches a
   stored one. Turning that into a working key requires a SHA-256 preimage of a
   stored digest, which is infeasible. This is the usual pattern for
   hashed-token lookup.
2. **The old loop was not constant-time either.** Its running time grew with the
   number of stored hashes and revealed the registry size. It cost O(n) per
   request: about 120 ms at p99 with 1M identities, which is itself a
   denial-of-service lever.
3. **Signed requests never took this path.** Signing agents (F3) are resolved
   by `credential_id` after an Ed25519 signature check. Bearer keys are already
   refused in enforcement deployments that require signed agents.

## Benchmark: before vs. after (`benchmarks/registry_lookup.py`)

"Before" is the replaced algorithm, run against the same registry object.
Lookups are random positions, 10% unknown. Times are in microseconds. "After"
uses 100,000 samples per cell. "Before" uses as many samples as fit in a 20 s
budget (243–89,447). The run shared the host with other test processes.

| Identities | Method | Before p50 / p95 / p99 | After p50 / p95 / p99 | CPU per call, before → after |
|---:|---|---|---|---|
| 10k | has_credential | 281 / 520 / 624 | 0.28 / 0.42 / 0.57 | 288 → 0.46 |
| 10k | is_registered_principal | 241 / 412 / 518 | 0.35 / 0.62 / 0.85 | 239 → 0.50 |
| 10k | authenticate | 773 / 829 / 965 | 1.19 / 1.55 / 2.05 | 754 → 1.37 |
| 10k | resolve | 766 / 1,063 / 1,141 | 1.02 / 1.36 / 1.74 | 766 → 1.16 |
| 100k | has_credential | 2,851 / 4,405 / 5,886 | 0.47 / 0.78 / 0.94 | 2,868 → 0.59 |
| 100k | is_registered_principal | 3,020 / 4,708 / 6,121 | 0.82 / 1.32 / 1.57 | 3,031 → 1.01 |
| 100k | authenticate | 7,706 / 9,974 / 10,740 | 1.91 / 2.76 / 3.67 | 7,829 → 2.12 |
| 100k | resolve | 8,085 / 12,076 / 12,203 | 1.87 / 2.65 / 3.54 | 9,554 → 2.11 |
| 1M | has_credential | 59,523 / 92,614 / 98,436 | 0.86 / 1.26 / **1.50** | 61,333 → 1.06 |
| 1M | is_registered_principal | 53,538 / 84,133 / 87,673 | 1.20 / 1.65 / **1.95** | 54,507 → 1.37 |
| 1M | authenticate | 78,773 / 115,667 / 123,955 | 2.17 / 3.42 / **4.67** | 81,461 → 2.46 |
| 1M | resolve | 67,745 / 105,310 / 118,229 | 2.44 / 3.91 / **5.51** | 74,366 → 2.90 |

**Target: p99 under 1 ms per local lookup at 1M identities.** Met by every
method: the worst p99 is 5.5 µs. `authenticate`/`resolve` include hashing the
presented key.

### Memory

Measured with `tracemalloc`; the registry total includes the indexes. The
indexes add about 24% to the registry. Peak process RSS during the whole
benchmark was 2.0 GiB, because the "before" scans build temporary lists.

| Identities | Registry | Of which indexes | Load time |
|---:|---:|---:|---:|
| 10k | 5.2 MiB | 1.5 MiB | 0.26 s |
| 100k | 51.5 MiB | 13.3 MiB | 3.2 s |
| 1M | 493 MiB | 117 MiB | 38.8 s |

### Garbage-collector pause (found by this work)

With 1M entries loaded, one full collection of Python's cyclic garbage
collector took **299 ms**. That is long enough to make a 0.5 s Redis call time
out under load. It fails closed (503), but it is a latency spike.

`AgentCredentialRegistry.from_file` now calls `gc.freeze()` for registries of
10,000 entries or more. The registry lives for the whole process, and a full
collection afterwards measured 0.0 ms. Only the startup loading path does this:
frozen objects are never collected, so plain registry objects (tests, tools)
are left alone. In the mass-revocation run below no full collection happened
during the measured window, so freezing changed its numbers only marginally;
the 299 ms is a separate direct measurement.

## Mass revocation: 100,000 of 1M under load (`benchmarks/mass_revocation.py`)

Setup:

- real `redis-server` and the production `RedisRevocationRegistry`;
- 64 concurrent revokers;
- 16 concurrent request workers, each running the two checks the auth
  middleware does per request: registry lookup, then the uncached revocation
  check.

| Measure | Result |
|---|---|
| Revocation time | 10.4 s (9,636 per second) |
| Revoke acknowledgement p50 / p95 / p99 / max | 6.5 / 8.4 / 9.5 / 11.4 ms |
| Requests during revocation | 25,040 (7,564 refused as revoked) |
| Request check p50 / p95 / p99 / max | 6.5 / 8.3 / 9.5 / 11.4 ms |
| **Requests accepted after their credential's revocation was acknowledged** | **0** |
| Revoked credentials not refused afterwards | 0 of 100,000 |
| Untouched credentials wrongly refused | 0 of 9,011 sampled |
| Redis calls refused, then retried | 0 |

The latencies are dominated by 80 concurrent operations sharing one event loop
and one Redis. The registry lookup itself is a few microseconds.

An operator revoking one credential does no full pass over the registry:
`has_credential` is O(1), the revocation list uses `SADD`/`SISMEMBER`, and the
audit append reads only the tail of the log (P2-A2).

This measures the layer, not an HTTP deployment across hosts. The end-to-end
million-identity run is PR #197.

## Where the time goes now (`benchmarks/profile_cycle.py`)

The profile ran 2,000 signed agent requests with 1M registered identities,
then 2,000 full governed executions on in-memory backends. Under `cProfile`
a request takes about 0.21 ms and an execution about 1.9 ms. The registry no
longer appears in either profile.

The top three costs of a full execution:

1. **Audit append: about 55%.** There are two appends per execution
   (`pre_actuation` and the result). Each one fsyncs (31% of the total), opens
   files about four times, takes the inter-process lock, and checks the head
   file (`_holds`, `_read_last_entry`).
2. **Ed25519 verification: about 15%.** This is the mandate signature plus the
   gate's token check. On the request path, verifying the agent's request
   signature is 71% of authentication time.
3. **Canonical JSON: about 7%.** There are 11 `json.dumps` calls per execution
   (canonical bytes for signing, hashing and audit).

**Candidates that keep every check:**

- Group commit: one fsync for several concurrent appends, each still waiting
  for its own fsync before it returns.
- Keep the log file descriptor open instead of reopening it.
- Reuse canonical bytes already computed for the same payload.

**Not candidates:** skipping fsync, caching signature results across requests,
and sampling the revocation check. Each would weaken a guarantee.

## Tests

`tests/test_registry_lookup_scaling.py`:

- **Lookup time:** 100x the identities stay within 3x the lookup time, for all
  four methods and for unknown keys.
- **Full-scan guard:** a test fails if a per-request check walks the registry
  (no timing involved).
- **Answers unchanged:** tenant, revoked, unknown, missing and multi-tenant
  cases give the same results as before.
- **Registry versions:** a duplicate in the last row leaves no object; indexes
  are read-only; indexes agree with the entries; a new version inherits
  nothing from the old one.
- **GC freeze:** applied only to large registries loaded from file.

**Non-vacuity:** with the old `agent_identity.py`, all five timing tests fail.
