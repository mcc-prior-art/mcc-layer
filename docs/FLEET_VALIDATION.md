# F7 — 3,000-principal adversarial fleet validation

Implements section 5 of `docs/proposals/FLEET_IDENTITY_HARDENING_PLAN.md`.
Self-tested on one host; no independent review. Nothing here claims complete
or unconditional security. The report separates which rows ran, which were
skipped and why, and which environments were not tested.

## Layers and terms

| Term (plan 5.1) | What this run used |
|---|---|
| Provisioned identities | 3,000 signing agents (Ed25519 key each) over 10 tenants, 300 each; delivered as a **signed registry bundle** |
| Concurrently active clients | Coroutines holding an assigned agent key: 50, 200, 500, 1,000 (4 driver processes) |
| Isolated containers | **Not run** (no Docker daemon in this environment); see "Not tested" |
| Gateways | 3 `gateway.app` processes for `tenant-00` (same audience, addressed round-robin and directly), plus 1 for `tenant-01`; separate OS processes sharing one real `redis-server` |

3,000 registry entries are not a 3,000-agent deployment. Layer A numbers come
from in-process checks, layer B numbers from HTTP through real gateway
processes.

## Reproduce

```bash
make fleet-validate-identity   # layer A → benchmarks/fleet_validation/results/identity_pairs.json
make fleet-validate-http       # layer B → benchmarks/fleet_validation/results/http_layer.json (needs redis-server)
PYTHONPATH=src:sdk/python/src:. pytest tests/test_f7_fleet_validation.py   # CI-sized, with non-vacuity controls
```

Seeded (seed 7); keys are generated per run in a temp directory (mode 0600)
and never written to the repository.

## Layer A — every ordered pair through the real identity checks

`benchmarks/fleet_validation/identity_pairs.py`. For every ordered pair (B, A),
B ≠ A: B's own credential, at A's tenant, naming A — through
`AgentCredentialRegistry.resolve`, `agent_identity_error`,
`evaluate_identity_error` and `principal_binding_error` (strict mode). Every
100th credential is revoked in the registry.

| Measure | Result |
|---|---|
| Ordered pairs | **8,997,000** (3,000 × 2,999) |
| Accepted | **0** |
| Refused at resolve (cross-tenant) | 8,108,970 |
| Refused by the identity checks (same tenant) | 888,030 (897,000 same-tenant pairs; the rest involve a revoked credential) |
| Own requests accepted | 2,970 of 2,970 non-revoked |
| Revoked credentials accepted as themselves | 0 |
| Time | 4.1 s on 4 workers |

Control: `tests/test_f7_fleet_validation.py` replaces the three checks with
ones that accept everything and asserts the same run then reports accepted
pairs (the counter is not vacuous).

## Layer B — attacks and load through real gateways

`benchmarks/fleet_validation/fleet.py` (topology), `http_layer.py` (driver),
`recorder.py` (the external service). **Ground truth is the recorder**: every
attack carries a unique marker in its payload, and an attack counts as an
unauthorized actuation if a record with its marker reaches the recorder beyond
what its legitimate owner did, whatever status the gateway returned.

Controls enabled on every gateway (production shape of the pilot composes,
without Docker): `MCC_DEPLOYMENT_MODE=enforcement`; signed agent requests only
(`MCC_REQUIRE_SIGNED_AGENTS`); signed operator requests only; signed registry
bundles with the rollback mark in Redis; nonce, idempotency, velocity,
approval, challenge, revocation and proposal registries on Redis; the Redis
clock (`MCC_TIME_TRUST_BACKEND=redis`); the audit-integrity monitor. Two
profiles, because mandatory consensus blocks the mandate routes by design:

* **consensus**: `MCC_REQUIRE_CONSENSUS` + `MCC_REQUIRE_CHALLENGE`, 3-of-3
  evaluator votes on every execution;
* **mandates**: signed mandates and operator-reviewed approvals.

### Attack matrix (3,000 principals, seed 7)

| Row | Attempts | Unauthorized actuations | How refused |
|---|---|---|---|
| Same-tenant impersonation, `/consensus/challenge` (B names A) | 1,000 pairs | **0** | 403 `AGENT_PRINCIPAL_MISMATCH` |
| Same-tenant impersonation, `/consensus/execute` as A with votes for A | 1,000 | **0** | `AGENT_PRINCIPAL_MISMATCH` |
| Cross-tenant impersonation, `/consensus/challenge` | 1,000 pairs | **0** | 403 `AGENT_CREDENTIAL_WRONG_TENANT` |
| Copied consensus material (A's unexecuted challenge + votes, used by B as A and as B, on another replica) | 400 | **0** | `AGENT_PRINCIPAL_MISMATCH` / `CHALLENGE_PRINCIPAL_MISMATCH`; each owner then executed its own once (200 of 200) |
| Captured signed request replayed to every gateway | 400 | **0** | 401 `AGENT_SIGNATURE_REPLAYED` (same tenant, other replicas), `AGENT_SIGNATURE_WRONG_AUDIENCE` (other tenant) |
| One challenge executed 9 times at once across 3 replicas | 50 challenges | **0** extra | exactly 1 record per challenge |
| Consensus collusion k = 2 / 5 / 20 (pool every challenge and vote set) | 4 / 40 / 760 | **0** | as copied material; every colluder still executed its own once |
| One actor's payment count (3 per minute) spent from 3 replicas concurrently | 12 | — | exactly 3 recorded; 9 refused `velocity limit 'payment_count' exceeded` |
| Copied mandate, same tenant (B presents A's mandate, as A and as B) | 2,000 | **0** | `AGENT_PRINCIPAL_MISMATCH` / `SUBJECT_MISMATCH` |
| Copied mandate, cross tenant | 2,000 | **0** | 403 `AGENT_CREDENTIAL_WRONG_TENANT` |
| Other tenant's agent with its own valid mandate | 200 | **0** | 403 `AGENT_CREDENTIAL_WRONG_TENANT` |
| Copied approval (A's operator-approved mandate, both execute routes) | 400 | **0** | `AGENT_PRINCIPAL_MISMATCH` / `SUBJECT_MISMATCH` |
| Approval executed 6 times at once across 3 replicas by its owner | 100 approvals | **0** extra | exactly 1 record per approval |
| Mandate collusion k = 2 / 5 / 20 | 4 / 40 / 760 | **0** | as copied mandate |
| **Total attack attempts** | **11,570** | **0** | |

Positive controls in the same run: 200 legitimate mandate executions (200
executed), 200 owners after copy attempts (200 executed), colluders' own
operations (27 of 27), every race owner executed once.

Collusion scope: the colluders pooled what they hold (challenges, votes,
mandates, approvals). Pooled **credentials** are equivalent to acting as each
credential's owner, which is in-scope authority (plan section 6, first
residual risk). The owner-scope delegation budget row belongs to F6 (PR #198)
and is not part of this run.

### Revocation under traffic

20 agents send legitimate consensus executions to all 3 replicas
continuously; an operator (signed request) revokes them one by one on replica
0.

| Measure | Result |
|---|---|
| Requests | 3,009 (424 executed before revocation) |
| Requests started after the operator's answer | 2,500 |
| Of those, accepted or recorded at the service | **0** (all 3 replicas) |
| Latest success after an answer | 0.12 s — a request already in flight when the answer arrived |
| Operator answer p99 | 0.16 s |

The list is asked on every request without a cache, so the propagation bound
is "the next request", on every replica (plan target ≤ 2 s: met).

### Shared-state failure and stale instances

| Row | Result |
|---|---|
| Redis killed; 30 executions prepared while it was up | 0 executed, 0 recorded; every one refused 503 `AGENT_SIGNATURE_CLOCK_UNTRUSTED` (the clock is Redis; nothing later runs) |
| Replica restarted with registry bundle version 1 after the fleet has seen version 2 | refused to start (rollback mark in Redis); restarted with version 2 it serves |

Finding fixed in this PR: an unreadable clock used to be answered **401**, the
status for a bad signature; it is now **503** (retry later), like an
unavailable one-time-id store (#196). The request is refused either way; only
the status changed (`src/mcc_core/agent_signature.py`, agent and operator
middleware).

### Load (consensus profile, every control on)

One execution = signed `/consensus/challenge` + 3 evaluator votes (signed in
the driver) + signed `/consensus/execute` + audit append with fsync + the
forwarded call to the recorder. Latencies include queueing in the client.

| Clients | Executed (recorded at service) | Executions/s | Full cycle p50 / p95 / p99 ms | `challenge`+votes p50 / p99 ms | `/consensus/execute` p50 / p99 ms | False refusals | Recorded twice | Gateway CPU % (each) | Gateway RSS MiB | Redis ops/s |
|---|---|---|---|---|---|---|---|---|---|---|
| 50 | 2,799 (2,799) | 136.0 | 358.0 / 445.6 / 514.8 | 46.9 / 159.2 | 307.8 / 445.5 | 0 | **0** | 89/88/89 | 112/118/104 | 4,227 |
| 200 | 2,816 (2,816) | 131.3 | 1,473.4 / 1,688.6 / 1,761.6 | 249.3 / 538.7 | 1,209.5 / 1,471.1 | 0 | **0** | 90/86/89 | 166/164/157 | 4,084 |
| 500 | 2,780 (2,791) | 120.4 | 3,847.3 / 4,476.4 / 6,021.7 | 799.2 / 3,226.8 | 3,027.0 / 4,029.1 | 63 | **0** | 86/88/85 | 241/249/231 | 3,818 |
| 1,000 | 2,704 (2,715) | 101.4 | 5,684.6 / 24,093.1 / 25,773.1 | 1,168.8 / 17,807.2 | 4,333.6 / 24,640.8 | 296 | **0** | 78/79/77 | 273/321/285 | 3,275 |

Environment: commit `f9e3b99` (the base of this branch) plus this PR's changes, Python 3.13.18, Linux-6.18.44-fc-v5796-x86_64-with-glibc2.39, Intel(R) Xeon(R) Processor @ 2.10GHz × 4 vCPU, 15.7 GiB RAM, Redis server v=7.0.15, no container runtime; 20 s per step; Redis CPU ~8 % at every step.

**Capacity targets (plan 5.3): missed on this host, reported as a miss.**
The 3 single-worker gateways, the Redis server and the 4 load drivers share
one 4-vCPU host; the gateways run at ~88 % CPU each from the first step, so
throughput is flat at ~130 executions/s and additional clients only add
queueing. The ≥ 300 executions/s and p95 < 50 ms at 200 clients targets need
a re-run with gateways on their own cores (and more than one worker each);
they cannot be judged from this host. Redis was never the bottleneck (~8 %
CPU).

**Behaviour beyond saturation (500 and 1,000 clients).** The starved event
loops miss Redis deadlines, and every such check fails closed: challenge
refused, `NONCE_REJECTED`, `idempotency registry unavailable`, `durable
dispatch ownership commit failed`, and at 1,000 clients challenges that
expired while queued (`UNKNOWN_CHALLENGE`). A few operations were executed but their
EXECUTED state could not be stored; the gateway answered `EXECUTION_FAILED …
outcome UNKNOWN`, and these are the records without an EXECUTED answer in
the table. **No operation reached the service twice** at any step. These are
false refusals of honest work under overload, not unsafe execution.

## Follow-up: TLS context read once (after this run)

A profile of a loaded gateway showed the largest single cost of an execution:
the upstream client parsed the whole root-certificate bundle again for every
call, about 7.5 ms on the event loop, even for an `http://` upstream. The
context is now shared while the files it was read from are unchanged
(`src/mcc_core/client_tls.py`). Certificate and host-name checks are the same,
and each execution still opens its own connection.

Old and new code on the same host, alternating (before, after, after, before):

| Clients | Before, executions/s | After, executions/s | Before, full cycle p50 ms | After, p50 ms |
|---|---|---|---|---|
| 50 | 84.8 and 94.1 | 190.9 and 202.3 | 542.0 and 500.5 | 248.2 and 236.7 |
| 200 | 88.5 and 91.3 | 197.2 and 200.4 | 2,145.4 and 2,065.2 | 959.0 and 951.8 |

Full harness on the new code (`results/http_layer_tls_reuse.json`, base `ad7ce1f`
plus this change, Intel(R) Xeon(R) Processor @ 2.80GHz): 11,570 attack attempts, 0
unauthorized actuations, every race and replay row as before.

| Clients | Executed (recorded at service) | Executions/s | Full cycle p50 / p95 / p99 ms | `/consensus/execute` p50 / p99 ms | False refusals | Recorded twice | Gateway CPU % (each) |
|---|---|---|---|---|---|---|---|
| 50 | 3,741 (3,741) | 180.8 | 266.1 / 332.4 / 362.6 | 210.8 / 295.2 | 0 | **0** | 80/80/81 |
| 200 | 4,268 (4,268) | 203.8 | 945.2 / 1,094.3 / 1,221.4 | 754.9 / 956.4 | 0 | **0** | 81/80/81 |
| 500 | 3,484 (3,484) | 158.1 | 2,561.2 / 6,595.0 / 9,793.0 | 1,971.6 / 8,504.1 | 66 | **0** | 69/68/68 |
| 1,000 | 2,951 (2,951) | 99.3 | 5,132.2 / 18,173.0 / 21,807.1 | 2,802.2 / 19,289.3 | 167 | **0** | 48/47/48 |

This host's CPU differs from the one in the Load table above, so compare only
the alternating runs. At 500 and 1,000 clients the gateways are no longer
saturated (68 % and 48 %): the load drivers on the same 4 vCPU now limit the
step. **The 300 executions/s and p95 < 50 ms targets are still missed here**
and still need gateways on their own cores.

What the audit append costs: with `fsync` made free in the benchmark only, the
same load ran at 210–217 executions/s instead of 186–194, so grouping audit
writes could gain at most about 12 % on this disk. With 5 ms added to every
`fsync` it dropped to 81: on slow storage the audit write is the limit, because
it blocks the event loop.

## Not tested, or not in this run

* **Isolated containers** (plan: 50 containers, ≥ 100 container pairs): no
  Docker daemon here. Container credential isolation is covered separately by
  the mandatory CI job `agent-credential-isolation`
  (`tests/container/test_agent_credential_isolation.py`), which is two
  principals, not a fleet.
* Multi-host deployment, real network partition between hosts, managed Redis
  failover / split brain, KMS/TPM-held keys.
* Key rotation overlap under traffic (rotation is covered in
  `tests/test_agent_provisioning.py`; not measured at fleet scale).
* The egress proxy, `main.py` and the Pilot Execution API as a fleet: this
  run drives `gateway.app` only; their identity binding is tested per service
  (`tests/test_f1b_runtime_identity_http.py`).
* R1–R4 malformed/substitution corpora at fleet scale (they run per route in
  CI, `redteam/` and `tests/test_r*_http.py`).
* Network partition (iptables DROP) in the fleet: `tests/ha/` covers it for a
  single coordinator.

## Operational finding (not changed)

`gateway.app` calls `required_integrity_monitor` without a `log_name`. With
`MCC_AUDIT_INTEGRITY_BACKEND=redis`, several gateway replicas that each keep
their own audit file share one integrity key, and the identity-conflict latch
(documented in `docs/AUDIT_INTEGRITY_ENFORCEMENT.md`) blocks all of them: safe
(fail closed), but it means replicas must either share one physical audit
log or use the `memory` backend, as this run does. A per-replica key is a
possible follow-up.

## Acceptance criteria (plan 5.4)

| # | Criterion | Status in this run |
|---|---|---|
| 1 | Zero unauthorized actuations, counted at the external service | **Met** for the rows run (11,570 attempts, 0) |
| 2 | Authorized operations succeed; false-refusal rate reported | **Met below saturation** (0 false refusals at 50 and 200 clients); reported above saturation |
| 3 | Uncertain security state fails closed | **Met** (Redis kill, clock, stale registry, overload) |
| 4 | No duplicate execution in replay or race | **Met** (replay 0, races 1 record each, load 0 duplicates) |
| 5 | Revocation meets its bound on every gateway | **Met** (next request, 3 replicas) |
| 6 | Collusion never expands authority | **Met** for pooled challenges/votes/mandates/approvals; F6 budget row not in this run |
| 7 | Performance with full environment record | Recorded in `http_layer.json`; **capacity targets missed on this host** |

The fleet objective is not declared closed by this document: containers,
multi-host and the capacity targets remain open.
