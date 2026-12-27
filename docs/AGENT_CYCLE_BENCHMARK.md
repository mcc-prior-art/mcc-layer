# Signed agent requests and disk audit

This Linux microbenchmark complements [the existing coordinator benchmark](LOW_LATENCY_AUTHORITY_PLANE.md).
It measures one valid request per distinct Ed25519 keypair. The process holds
both the synthetic agents and the decision issuer. This arrangement measures
work and memory cost without demonstrating production key isolation.

## Reproduction

Use a clean checkout with Python 3.12, util-linux (findmnt) and a local disk.
The temporary journal goes under the working directory unless --disk is set.
Confirm the backing storage yourself. A filesystem label cannot establish
power-loss durability. Each invocation creates new keys and a fresh log.

```sh
set -e
python -m pip install -r requirements.txt
export PYTHONPATH=src:.
for mode in cycle isolated
do
  for threads in 1 4 8
  do
    flag=""
    if [ "$mode" = isolated ]; then flag=--isolated; fi
    python -m benchmarks.agent_cycle --agents 10000 --threads "$threads" $flag
  done
done > agent-cycle.jsonl
python -m pytest -q tests/test_agent_cycle_benchmark.py
```

## Method

- A fresh process generates Ed25519 agent keys and builds a public-key registry
  and mandates. Key generation is timed separately. All agents have the same
  permission. Each signs one proposal for its own synthetic resource.
- The verifier checks the expected actor, key ID, action and Ed25519 signature.
  AuthorityModel evaluates the mandate. DecisionEngine signs a short-lived
  token with a separate issuer key. ExecutionGate checks that token, subject,
  action, payload and replay state. A benchmark lock serializes access to one
  shared in-memory nonce registry across thread-local event loops.
- Every success appends a record to one shared AuditLog with its normal lock
  and fsync. After timing, verify the full hash chain and compare all actor,
  token ID and payload digest tuples against expected records. Reject duplicate
  token IDs. Any error aborts the run. Temporary logs are removed on exit.
- Closed loop, one operation in flight per worker, static strided assignment.
  Cycle time runs from beginning of signing to completion of append.
  Throughput divides completed operations by wall time across all workers.
  Stage durations include contention. Quantiles use nearest rank in milliseconds.
  In isolated mode each stage processes the entire batch before the next begins,
  with intermediate values buffered in memory. Isolated ops/s are separately
  measured rates. Adding stage percentiles cannot reconstruct cycle p99.
- RSS includes the interpreter, allocations and test instrumentation. VmHWM is
  sampled before post-run validation. The key registry delta includes setup
  buffers and allocator overhead. It excludes models and agent processes.

The workload includes no remote network, LLM, Redis, coordinator or external
actuation. It cannot establish maximum agent capacity, behavior under failures,
distributed replay protection or an SLA. Compare identical workloads and storage
when repeating measurements. Do not infer denial rates from this allow-only run.

## Observed sample

[Raw measurement summaries](../benchmarks/agent_cycle.sample.json) cover a
single run per mode and thread count on a virtual Linux host, AMD EPYC 9V74,
nine logical CPUs in the affinity mask, ext4 on /dev/vdb, Python 3.12.16,
cryptography 51.0.1. Runtime source came from 38133a75. The runs were
sequential with 10,000 fresh keys per process. Do not combine the six runs
into a concurrency claim.

| Workers | Cycle ops/s | p50 ms | p95 ms | p99 ms | Audit p99 in cycle ms | Peak RSS MiB before validation |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 1 | 556.10 | 1.64 | 2.29 | 3.79 | 3.06 | 49.42 |
| 4 | 748.65 | 1.25 | 21.56 | 103.23 | 102.32 | 49.69 |
| 8 | 770.74 | 1.26 | 62.06 | 162.87 | 162.18 | 49.44 |

All six logs matched their 10,000 expected records and passed chain verification.
The largest measured delay in the full cycle was the shared audit append,
including lock acquisition and fsync. At eight workers its p99 was 162.18 ms,
whereas isolated append p99 was 1.79 ms. The access pattern matters. Percentiles
are computed independently. This experiment does not separate lock wait from
storage latency. The next measurement should instrument those two costs before
changing persistence or locking behavior.

## Follow-up timing probe (separate run)

The following diagnostic run added timers to the existing lock context and
fsync without changing their behavior or the production source. On the same
machine, 8 workers completed 10,000 verified records at 764.33 ops/s. Cycle
p99 was 163.00 ms. The time to enter AuditLog._locked had p50/p95/p99 of
0.008/60.46/161.49 ms. The corresponding fsync times were 0.56/0.91/1.80 ms.
Each timer recorded 10,000 samples. In this run contention for the shared
journal dominated slow requests. Lock entry includes opening the lock file,
waiting and scheduling. This does not establish a universal storage limit.

Reproduce in a separate process from the same checkout and environment.
The original methods are called exactly once for each measured operation.

```sh
PYTHONPATH=src:. python - <<'PY'
from benchmarks import agent_cycle as b
import contextlib,os,tempfile
from pathlib import Path
from unittest.mock import patch
locked=b.AuditLog._locked
fsync=os.fsync
wait=[]
sync=[]
@contextlib.contextmanager
def timed_lock(log):
    start=b.clock()
    with locked(log):
        wait.append(b.clock()-start)
        yield
def timed_sync(fd):
    start=b.clock()
    result=fsync(fd)
    sync.append(b.clock()-start)
    return result
with tempfile.TemporaryDirectory(dir=Path.cwd()) as tmp:
    with patch.object(b.AuditLog,'_locked',timed_lock),patch.object(os,'fsync',timed_sync):
        r=b.run(10000,8,Path(tmp))
    print(r['cycle'],r['verified_records'],r['audit'])
    for name,x in [('lock',wait),('fsync',sync)]:
        print(name,len(x),b.stats(x),sum(x)/len(x)/1e6)
PY
```
