# AXLOGIQ • MCC-Core million-identity experiment

[Engineering report](../../../docs/MILLION_IDENTITY_BENCHMARK.md) · 2 January 2027. The source under test is the unmodified [mcc-layer commit 5a9a087](https://github.com/mcc-prior-art/mcc-layer/tree/5a9a087d5f032620e3d283d4481a165831840815). The harness was added later. The files here contain aggregate results. They exclude secret keys, disposable credentials and raw event journals.

## Check the recorded results

From the root of this revision, run the following with Python 3.12. No services are required.

    python benchmarks/fleet_load/million/verify.py benchmarks/fleet_load/million

[Core run](core.jsonl) · [Authentication run](run.jsonl) · [Operator API](online.jsonl) · [Lookup samples](lookup.jsonl) · [Verifier](verify.py) · [Dependencies](../requirements.txt)

## Reproduce

Use an isolated disposable Linux machine, Python 3.12 and local disk. Allow at least 9 logical CPUs and 10 GiB RAM to approximate this environment. Use a fresh checkout without live service settings, secrets or externally exposed ports. These programs use Linux fork, temporary synthetic keys, non-persistent Redis instances and local HTTP servers. Only benchmark child processes are killed. Do not run Python with optimizations. Install the pinned packages in an isolated virtual environment with redis-server on PATH. The redislite package includes a Linux build.

Start in the root of the revision containing this guide. Use a fresh worktree at the measured revision and copy only the benchmark files into it. Fetch the historical commit first if your clone is shallow.

    lab=$(mktemp -d)
    git worktree add --detach "$lab/mcc-layer" 5a9a087d5f032620e3d283d4481a165831840815
    git archive HEAD benchmarks/fleet_load | tar -x -C "$lab/mcc-layer"
    cd "$lab/mcc-layer"
    python3.12 -m venv .venv
    source .venv/bin/activate
    python -m pip install -r benchmarks/fleet_load/requirements.txt
    bash benchmarks/fleet_load/million/reproduce.sh

The reproduction script writes new logs to a temporary directory and checks counters. It runs sequentially to minimize interference. In the original experiment some runs overlapped on the same machine. Timing will vary. A fresh run validates hashes, per-actor membership, dispatch counts, responses and revoked identifiers during execution. The saved counters alone cannot reconstruct those proofs. The included worker harness gained an optional cycle mode and progress reporting after the initial authentication run. The initial pilot was a smoke test. All published million-scale figures come from the full runs.

## Measurement contract

1. **run.jsonl** measures authentication. Each of eight processes generates 125,000 distinct Ed25519 keys and installs a credential shard. Every tenth credential first proves it is active with a valid signed request. Every coroutine reaches a barrier before release. The parent starts revoking the selected 100,000 credentials via the MCC Redis registry interface with 32 writers. Other requests can proceed in parallel. Selected tasks wait for batch acknowledgement, then compete for the same bounded slots. Queue time can be substantial. Each request is freshly signed when admitted. The middleware checks signature, body binding, request nonce and shared credential status. This experiment ends at the test endpoint.
2. **core.jsonl** repeats with fresh keys on 16 shards of 62,500 identities. The simulator maps an authenticated identity to a fixed synthetic action and resource. Accepted requests proceed through AuthorityModel, DecisionEngine, signed token, ExecutionGate with Redis nonces, another credential check, AuditLog.append with fsync, and an in-memory dispatch record. Each shard checks its hash chain and compares the actor and token identifiers against the complete allowed set. Denials have aggregate counters, not individual dispatch journal entries. This is a composed harness, not the full Gateway HTTP stack. The revocation list is stable for the allowed identities. A revoke arriving between the final check and dispatch was not tested.
3. At the end of each run **gateway_probe.py** merges all public keys into one in-memory AgentCredentialRegistry. Construction rejects duplicate signing keys and credential IDs. Five forked Gateway fixtures receive the same registry. A fixed subset of 20 keys per shard visits each process over localhost HTTP. The harness stops two processes between waves and retests on the three remaining endpoints. The signed requests go through the real mandate route backed by a test upstream. Chain checks include the terminated processes.
4. **online.jsonl** is a separate fresh experiment on one million registered keys. One hundred selected agents first execute against all five gateways. One credential at a time is then revoked by the HTTP operator API. All available gateways receive a fresh request after each acknowledgement. Two gateways are killed after 50 revocations. Three background streams of unrelated requests continue on known surviving endpoints. Final checks revisit every revoked credential on each survivor. The timing arrays are nearest-rank p50, p95, p99 and maximum, in milliseconds. The second array measures time to receive all probe responses after an acknowledgement, not exact propagation time.
5. **lookup.jsonl** measures the existing registry membership check with 11 timed samples per position after one warmup, excluding key generation. The fixture uses signing credentials only.

The worker service_ms arrays give local p50, p95 and p99 after admission. Distributed percentiles cannot be obtained by averaging them. The total timer begins at barrier release and ends after worker exit, including final validation for the core series. It excludes setup, the separate Gateway probe and key generation. The reported peak is per worker. The sum of the individual maxima is an upper bound, not a sampled global concurrency count.

## Scope

The hardware was one Linux environment on AMD EPYC 9V74 with 9 logical CPUs available, 9.7 GiB memory, ext4 storage, Python 3.12.16 and Redis 6.2.14. The core series overlapped the online and lookup tests. This package demonstrates logical workload scale, not one million network connections, actual LLMs, independent servers or simultaneous actions. Calls use synthetic local signers, a fixture issuer, test-only authority, non-production registries and simulated side effects. The lab shares a trust domain. In-memory registry creation does not test signed registry file startup. Revocation checks occur after acknowledgement, with no guarantee for actions already handed off. No external audit, cross-host failover, automatic rerouting, TLS benchmark, durability across host loss, or long-duration soak is claimed.
