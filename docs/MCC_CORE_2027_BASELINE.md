# MCC-Core engineering baseline · 1 January 2027

[README](../README.md) · [Reviewed source](https://github.com/mcc-prior-art/mcc-layer/tree/e9cade1111ac9c94487491b9cb58e5a583248678) · [Threat model and roadmap status through #182](security/STATUS_ADDENDUM_2027-01-01.md)

This snapshot covers the reference implementation through [#186](https://github.com/mcc-prior-art/mcc-layer/pull/186). It preserves the dated threat model and its findings. The updates below supplement that record for reviewers evaluating a pilot.

## Follow one operation

Consider an agent proposing a payment. The operator reviews the stored recipient, amount, constraints and expiry. Changing the recipient changes the operation that must be authorized. Even after a decision is signed, a credential revocation can still stop dispatch on the paths described below.

| Stage | What the implementation checks | Evidence |
| --- | --- | --- |
| Authenticate | Agents and operators can sign requests. In the isolated consensus pilot each evaluator has its own container and key. Authentication establishes who requested an action. | [Agent signing](https://github.com/mcc-prior-art/mcc-layer/pull/177), [operators](https://github.com/mcc-prior-art/mcc-layer/pull/181), [evaluators](https://github.com/mcc-prior-art/mcc-layer/pull/182) |
| Review | The operator can inspect the stored operation. A mismatched `review_digest` is rejected. Where review is required, omission also fails. The default maximum approval lifetime is one hour. | [Approval review](https://github.com/mcc-prior-art/mcc-layer/pull/154) |
| Authorize | The gate checks the signed decision against the operation. When consensus is required, the gateway, egress proxy and `main.py` bind consensus to the tenant. A challenge belonging to another tenant or principal is refused before signing. | [Gate](https://github.com/mcc-prior-art/mcc-layer/pull/172), [tenant binding](https://github.com/mcc-prior-art/mcc-layer/pull/185) |
| Dispatch | On gateway mandate, approval and consensus paths and the egress proxy, the coordinator rechecks the signed credential ID immediately before taking responsibility for dispatch. A revoked credential or unreadable revocation list blocks the handoff. | [Online revocation](https://github.com/mcc-prior-art/mcc-layer/pull/179), [dispatch tests](../tests/test_credential_recheck_at_dispatch.py) |
| Record and monitor | The gateway, egress proxy and `main.py` verify audit integrity at startup and periodically in enforcement mode. A periodic check leaves a detection interval. | [Audit monitor](https://github.com/mcc-prior-art/mcc-layer/pull/184) |

**Revocation limits.** A process-local list cannot propagate revocations to other instances. Use a shared backend for that purpose. The dispatch check depends on a signed `credential_id`. It does not cover tokens without that claim or cancel work after dispatch ownership is committed. The evaluation service in `main.py` issues decisions and leaves dispatch to the executor.

## What reviewers can reproduce

- **Enforcement.** The [internal corpus](../redteam/README.md) reports 175 blocked cases across 18 vectors. Positive controls exercise permitted actions through the same stack. CI requires at least 175 cases and zero successful attacks. The harness runs in process with in-memory backends and a recording actuator. Redis, HTTP routes, Docker networks, compromised hosts and theft of the agent's own credential are outside this result.
- **Interoperability.** The [adapter matrix](interoperability/MULTI_ADAPTER_PROOF.md) includes an optional Microsoft Agent Framework Python workflow using the shared Gateway. This tests workflow ingress. Microsoft Agent 365 deployments are outside its scope.
- **Sandbox boundary.** The [NVIDIA OpenShell pilot](https://github.com/mcc-prior-art/mcc-layer/pull/144) sends a proposal over loopback MCP with TLS inside the sandbox. A host-side process validates the receipt and passes it to a separate authorization process. The fixture uses a synthetic operation and establishes no vendor endorsement or production deployment.

## Performance evidence

The [benchmark methodology](AGENT_CYCLE_BENCHMARK.md) covers proposal signing and verification, policy evaluation, signed decision issuance, gate verification and a disk audit with per-entry sync. [PR #157](https://github.com/mcc-prior-art/mcc-layer/pull/157) compared the audit change on one host, one process per sample and 10,000 Ed25519 identities. Each cell shows **before → after**.

| Threads | Operations/s | Median (ms) | p99 (ms) |
| ---: | ---: | ---: | ---: |
| 1 | 545.84 → 534.13 | 1.66 → 1.52 | 4.32 → 6.23 |
| 4 | 736.43 → 818.20 | 1.29 → 4.08 | 102.33 → 16.03 |
| 8 | 713.97 → 896.49 | 1.34 → 8.09 | 183.49 → 19.48 |

The threaded runs improved throughput and p99 while median latency increased. Single-thread p99 also increased. These historical samples exclude network traffic and external actuation. Each identity submitted one proposal. The worker count determined concurrency.

## Before a pilot

Verify key custody, tenant mapping, the shared revocation backend and audit storage in the target deployment. Confirm the actual executor enforces the decision. Repeat measurements with the intended network, storage and actuator. Repository tests alone establish neither independent assurance nor production readiness.
