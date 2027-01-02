# One million synthetic agents. What happened when we revoked 100,000 credentials?

**AXLOGIQ · MCC-Core · Engineering report · 2 January 2027**

[Source commit 5a9a087](https://github.com/mcc-prior-art/mcc-layer/tree/5a9a087d5f032620e3d283d4481a165831840815) · PR #194 · Single Linux host · Self-administered

An agent can still sign a request with its private key after an operator revokes its credential. We tested whether MCC-Core would recognize the difference for a population of one million synthetic identities.

**900,000 permitted simulated actions. 100,000 revoked credentials refused. No revoked identity appeared in the dispatch records.**

[Core measurements](../benchmarks/fleet_load/million/core.jsonl) · [Authentication only](../benchmarks/fleet_load/million/run.jsonl) · [Operator API](../benchmarks/fleet_load/million/online.jsonl) · [Lookup timings](../benchmarks/fleet_load/million/lookup.jsonl)

## What the million measures

Each synthetic agent had a distinct Ed25519 key and one asynchronous task. All 1,000,000 tasks started and reached a common readiness barrier. Sixteen processes each served a shard of 62,500 identities, with a maximum of four requests admitted per process. This gave us a ceiling of **64 requests in flight**. One million agents were resident and waiting. They did not make one million simultaneous network calls.

Before the barrier, we checked that all 100,000 credentials selected for revocation could authenticate. When the barrier opened, 32 writers recorded revocations through the MCC Redis registry API as unrelated requests proceeded. The selected tasks waited for the whole batch to finish before submitting freshly signed requests. These checks therefore cover requests submitted after acknowledgement. They do not establish an instantaneous cut-off for work already in progress.

| Core series | Observed on this host |
|---|---:|
| Signed requests in the measured workload | 1,000,000 |
| Revocations acknowledged by Redis | 100,000 in 6.11 s |
| Rejections with AGENT_CREDENTIAL_REVOKED | 100,000 |
| Allowed actors matched to recorded test dispatches | 900,000 |
| Verified local audit chains | 16 |
| Barrier release through worker exit, including journal checks | 275.30 s |
| Mixed requests per second over this interval | 3,632.4 |
| Later load of the combined public registry | 12.20 s |

The harness signed each request as it entered its service slot. It bound the verified identity to a fixed synthetic action. Accepted requests went through policy evaluation, decision signing, ExecutionGate verification, a second credential check and a synchronous disk audit before a mock call. Each worker verified its chain and reconciled actor IDs and token IDs with the expected allowed set. Denied requests were counted separately. The timer excludes key generation, initial authentication and the subsequent HTTP experiment.

An earlier authentication-only run on eight shards processed 1,000,000 requests in 57.06 seconds. That measurement ends at middleware and must not be quoted as execution throughput.

## From a sharded workload to five HTTP gateways

We combined all one million public credentials in a single registry and loaded it into five local Gateway processes. We sampled the first 20 keys from each shard, including two revoked keys per shard. All 320 selected identities sent a request to each gateway. We then killed two processes and addressed the remaining three directly.

| Phase | Expected executions observed | Expected denials observed |
|---|---:|---:|
| Five gateways | 1,440 | 160 |
| Three survivors | 864 | 96 |

All five journal chains verified. The test used real HTTP mandate routes and a simulated upstream. There was no load balancer or automatic rerouting.

## What an operator sees under load

We repeated a smaller online experiment against a fresh million-entry registry on five local gateways. Each of 100 selected agents first completed an action on all five. An operator then revoked one credential at a time through the HTTP API. We killed two gateway processes after the 50th acknowledgement, while three streams of permitted traffic continued on the surviving processes.

- All 400 immediate probes and 300 final probes returned the expected refusal.
- The three control streams completed 907 actions. We matched 1,407 executions including the initial 500 to their results and accounted for all 100 revocation records.
- The median operator response took 97.035 ms. The 99th percentile was 157.20 ms.
- After acknowledgement, the median time to receive the last gateway refusal was 10.04 ms. The 99th percentile was 20.72 ms. This includes probe generation and response time. It cannot isolate propagation delay.

## The next performance question

The gateway serving operator requests completed 97 background actions. Its two peers completed 408 and 402. We timed the existing registry membership check separately, taking 11 samples after warmup for each key position.

| Registry size | First key, median | Middle key, median | Last key, median |
|---|---:|---:|---:|
| 10,000 | 0.58 ms | 0.82 ms | 1.02 ms |
| 100,000 | 5.58 ms | 8.11 ms | 10.79 ms |
| 1,000,000 | 58.62 ms | 92.80 ms | 106.85 ms |

At this commit, AgentCredentialRegistry.has_credential builds the entry list and scans it for an ID. The measured growth makes indexed membership a candidate for a controlled comparison. The experiment does not attribute the entire service slowdown to this function.

## Reproduction and limits

The [reproduction guide](../benchmarks/fleet_load/million/README.md) links to scripts, aggregate JSONL files, pinned Python dependencies, verification instructions and the measurement contract. All keys and actions were synthetic. The single host had nine logical CPUs available, 9.7 GiB RAM, ext4 and Redis 6.2.14. Some tests shared host resources. The experiment has not been independently replicated.

These results apply to the specified revision and test configurations. They do not establish the capacity of a production cluster, multi-host resilience, sustained performance, production key isolation, external side effects or safety under every possible ordering of revocation and dispatch. The next experiment should measure independent hosts under continuous traffic and separate pre-acknowledgement, in-flight and post-acknowledgement actions.
