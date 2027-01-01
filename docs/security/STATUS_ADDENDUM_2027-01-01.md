# MCC-Core Threat Model v1.0 — Status Addendum (PRs #125–#182)

**Document type:** Post-merge status addendum. Not a new security review, third-party assessment, certification, or production-readiness claim.
**Date:** 1 January 2027
**Repository state reviewed:** `main` at [`4cd7bdb`](https://github.com/mcc-prior-art/mcc-layer/commit/4cd7bdb) (merge of PR #182)
**Applies to:** [STRIDE Threat Model v1.0](./MCC_CORE_THREAT_MODEL_v1.0.md) and [Strategic Roadmap v1.2](./MCC_CORE_STRATEGIC_ROADMAP_v1.2.md) (both 28 Oct 2026)
**Previous addenda:** [PR #122 post-merge](./PR122_POST_MERGE_ADDENDUM.md), [PR #124 P1 completion](./PR124_P1_COMPLETION_ADDENDUM.md) (both 29 Oct 2026)

## 1. Scope and claim boundary

This addendum records which merged changes since the PR #124 addendum bear on the stable threat identifiers T-01 … T-12, and what each change explicitly does **not** cover. The original Threat Model and Roadmap **remain unchanged**; no identifier is renumbered or reused.

- **Source of every statement:** the merged pull request (its description, including its own "not covered" / "limits" section) and the tests present at `4cd7bdb`. Section 7 lists what was re-run for this addendum.
- **Status vocabulary.** Threat Model v1.0 §5 reserves `CLOSED (evidence-linked)` for independently reviewed paths. **Nothing here has been independently reviewed**, so this addendum uses:
  - **Implemented (self-tested)** — control in `main`, with negative tests in the repository's own CI;
  - **Partial** — control in `main` for some paths or deployments, with named gaps;
  - **Unchanged** — no relevant change in this range.
- **CI and the red-team corpus are self-administered evidence.** The corpus (`redteam/`) comes from an internal assessment, not a third party.
- **Reference vs. enforcement mode.** Many controls below are **mandatory only with `MCC_DEPLOYMENT_MODE=enforcement`**. The default `reference` mode keeps development settings and legacy migration modes available. A claim about a control applies to enforcement deployments unless stated otherwise.

## 2. Merged changes in this range, by area

58 pull requests were merged between #125 and #182. Several landed in `main` through an aggregating merge; the merge commit on `main` is given.

| Area | PRs | Merge commit(s) on `main` | Primary evidence at `4cd7bdb` |
| --- | --- | --- | --- |
| Status / governance docs | #125 | `66cc760` | — |
| P2-A latency (harness, O(tail) audit read, 10,000-identity cycle, threaded tail latency) | #126, #128, #151, #157 | `7794d7a`, `e600349`, `1ce2e39`, `5ea2ad9` | `docs/AUDITLOG_OPTIMIZATION.md`, `docs/AGENT_CYCLE_BENCHMARK.md`, `benchmarks/` |
| P2-B HA fault-injection lab | #127 | `6f71950` | `docs/HA_SAFE_DEGRADATION.md`, `tests/ha/` |
| P2-A3 audit integrity; mandatory in enforcement; truncation / rewrite detection | #129, #164, #175 | `feca652`, `e6bbe2d` (#169), `1f1127f` (#170) | `test_audit_integrity*.py`, `test_audit_head.py`, `test_enforcement_startup.py` |
| Red-team remediation R1–R4 (approval binding, numeric values, constraint keys, action names) | #130–#133 | `034b0a4`, `d20af86`, `cdab4ed`, `41b2c9a` | `test_r1_…` – `test_r4_…_http.py` |
| Identity: tenant binding, per-agent identity, consensus / runtime binding | #134–#137 | `1f0bd3a`, `31e07ac`, `56e5360`, `62a5d06` | `test_v05_*_http.py`, `test_f1_*.py`, `test_f1b_runtime_identity_http.py` |
| Identity: signed agent requests, online revocation, signing VoltAgent agents, signing operators, one key per evaluator | #177, #179, #180, #181, #182 | `d7de5e4` (#179), `10b3f8a`, `0551d39`, `4cd7bdb` | `test_agent_signature.py`, `test_agent_revocation.py`, `test_voltagent_signed_agents.py`, `test_operator_signature.py`, `test_compose_identities.py` |
| Enforcement startup guards | #155, #156, #176 | `3157620`, `62a5d06` (#156 was merged into the #137 branch and landed with it), `1f1127f` (#170) | `test_enforcement_startup.py` |
| Approvals: operator review + digest binding, TTL cap, decision audit; request limit | #154, #168 | `1252fca`, `e6bbe2d` (#169) | `test_approval_operator_review.py`, `test_approval_request_limit.py` |
| Egress: exact signed query, interceptor removed, query / path / body allowlists, decision audit, refusal limit, executor verifies the token | #159–#162, #165, #167, #171 | `db80a5a`, `7bc3353`, `a59500f`, `e6bbe2d` (#169), `1f1127f` (#170) | `test_egress_canonical.py`, `test_egress_destination_policy.py`, `test_egress_decision_audit.py`, `test_egress_refusal_limit.py`, `test_executor_authorization.py` |
| Gateway refusal audit; `/evaluate` idempotency binding | #163, #158 | `e6bbe2d` (#169), `60166e1` | `test_gateway_refusal_audit.py`, `test_main_idempotency_binding.py` |
| Gate strictness; one dispatch per transaction; mandate bounds | #172, #173, #174 | `1f1127f` (#170) | `test_gate_strict_verification.py`, `test_duplicate_execution.py`, `test_mandate_bounds.py` |
| Red-team corpus in required CI | #170 | `1f1127f` | `redteam/` (175 cases), `redteam/make_results.py --check` |
| Pilots / integrations (OpenShell + Agent 365 proposal-only MCP bridge, Microsoft Agent Framework adapter, synthetic approval and remediation pilots) | #141–#145, #149, #150, #152, #153 | various; #152–#153 via `e6bbe2d` (#169) | pilot-specific tests and workflows; not security-control changes |
| Maintenance / docs | #138–#140, #146–#148, #166, #178 | various | — |

## 3. Per-threat status (T-01 … T-12)

The register has no dedicated row for **one agent impersonating another agent** inside a tenant. That work (V05, F1, F1b, F2, F3) is recorded under **T-02** (Spoofing) and **T-08** (Elevation of privilege), without renumbering.

| ID | Status at `4cd7bdb` | What changed in this range | Explicit residual boundary (from the PRs) |
| --- | --- | --- | --- |
| **T-01** Owner consent spoofing | **Unchanged** since PR #124 (Partial) | Nothing new for owner consent. Agent-identity work does not establish human consent. | Real human-consent capture and provenance remain external to this code. |
| **T-02** Fake service / forged credentials / impersonation | **Partial** (substantially extended) | Per-agent identity bound to tenant and principal on every route and runtime (#134–#137). Agents sign requests with Ed25519 instead of sending a key (#177, #180, #181). Online revocation on every agent request, uncached; unreadable list → 503 (#179). Operators sign with their own registry; the audit names the operator (#181). Each evaluator in its own container with its own key; the gateway cannot read evaluator keys (#182). Executors verify the signed token themselves (#171). | A compromised agent can still sign as itself. Keys are files, not TPM/KMS. No mTLS / workload identity. Signed registry bundle with rollback protection is open. A request accepted before a revocation may still finish. Adding a credential needs a restart. Evaluators run the same code and take the verdict from the same gateway: keys are separated, judgement is not. In-process examples still use bearer keys. |
| **T-03** Payload / action tampering after approval | **Implemented (self-tested)** on the gateway mandate, approval and consensus routes and on the egress proxy | Approval-minted mandates bound to the exact approved operation on every route (#130); operator reviews the stored operation and approves a digest of it (#154). Invalid numeric values and constraint keys never authorize (#131, #132); action names cannot alter URLs (#133). `/evaluate` cache bound to the operation (#158). Egress sends exactly the signed query (#159); unlisted query parameters, paths and body fields are denied (#161, #165); the interceptor that governed only the body was removed (#160). The gate requires the action and payload (#172); executors check the exact action and payload before sending (#171). | The gateway's own upstream functions do not check the token themselves; they are called only behind the gate (#171). A signed hash does not prove the external bytes a counterparty received. |
| **T-04** Clock spoofing | **Unchanged** since PR #122 (Partial) | `src/mcc_core/trusted_time.py` is unchanged in this range. The gate now refuses a caller-supplied time (#172). | No authenticated UTC (NTS or equivalent). Redis TIME is a shared reference, not an authenticated time source. |
| **T-05** Repudiation | **Partial** (extended) | Approve / deny / invalidate recorded as `approval_decision` before any mandate is minted (#154), naming the signing operator (#181). Refusals before the coordinator are recorded (#162, #163). Tamper-evidence strengthened (see T-12). | A key signature is not proof of contemporaneous informed human consent. Mandate revocation and trust changes are signed but not in the audit chain (#181). |
| **T-06** Information disclosure | **Partial** (no new disclosure surface claimed) | New audit records hold hashes and codes, not raw path / query / header / body values or reason texts that can quote them (#154, #162, #163). Startup errors list problems, never key values (#155). The operator review route exposes the operation to operators only (#154). | No systematic data-minimization review across telemetry and exports. Selective disclosure / ZKP remains P3. |
| **T-07** Denial of service | **Partial** | Per-principal egress refusal limit (#167) and per-agent approval-request limit (#168), both atomic, with 503 when the registry is unavailable. Measured latency: 10,000 signed identities through decision, gate and fsynced audit; threaded p99 reduced from 102 / 183 ms to 16 / 19 ms at 4 / 8 threads, single-thread p99 worse (4.3 → 6.2 ms) in the same run (#151, #157). HA fault-injection lab (#127). | These are the only new rate limits in this range. Fail-closed integrity and revocation checks trade availability for safety by design. Benchmarks are single samples on virtual ext4, with no network or external actuation; no SLO, RTO or RPO is claimed. |
| **T-08** Self-approval / privilege elevation | **Implemented (self-tested)** in enforcement mode, for the paths listed | Enforcement refuses development settings: published / short keys, ephemeral signing or approver keys, `observe` mode, local fallback policy, process-local state, plain-HTTP / loopback egress (#155); the legacy identity and tenant modes (#156); a disabled integrity control (#164); an unapproved policy file or invented signing key in `main.py` (#176). Agent and operator registries cannot overlap (#181). The evaluator quorum holds no agent key (#180). | One operator is enough to approve (#181). `reference` mode still accepts development settings. Outside enforcement, the gateway and the egress proxy still start with a generated key (#176). |
| **T-09** Scope / aggregate-spend widening | **Partial** (extended) | A mandate needs a named resource scope and policy hash; its `max_amount` also bounds its total; payment fields must be real values (#174). Approval-request limit (#168). | Amounts are summed regardless of currency. With the in-memory backend the total resets on restart. Owner-scope aggregate budgets across several delegations (fleet plan F6) are open. |
| **T-10** State races / replay | **Implemented (self-tested)** | A nonce record is kept at least as long as its token (#172). One `transaction_id` is dispatched once, whatever idempotency key is used (#173). Cross-route single-use approvals (#130). | An operation without a `transaction_id` is protected only by its idempotency key. In-memory velocity counters are lost on restart. |
| **T-11** Duplicate dispatch after timeout / partition | **Partial** (extended) | After a restart, an in-memory idempotency registry is refilled from the audit chain; a chain that does not verify executes nothing (#173). | Cross-region durable state is not tested. Multi-host partitions remain unproven (`docs/HA_SAFE_DEGRADATION.md`). |
| **T-12** Audit rewrite / false receipts | **Partial** (substantially extended) | Automated integrity monitor with two independent fail-closed boundaries, issuance and dispatch (#129), mandatory in enforcement mode (#164). Truncation and full rewrite detected through `<log>.head` and the last verified head kept in the integrity registry (#175). Refusals and non-executed decisions recorded (#162, #163). External signed checkpoint anchoring (PR #96, before this range) remains the control for an attacker who controls storage. | `main.py` and the egress proxy have the head file but not the integrity monitor. An attacker controlling both log files can remove records written since the monitor's last pass (60 s by default). One who also controls Redis is caught only by external checkpoints. Receipt truthfulness still depends on the counterparty. |

## 4. Red-team corpus status

PR #170 runs the 175 cases of the internal assessment in the required CI job `tests`, in strict tenant and agent identity modes. `redteam/attacks/test_controls.py` shows that honest calls execute, so cases cannot pass because everything is refused. `make_results.py --check` fails if a case gets through or if fewer than 175 ran.

| Code | Blocked | Got through |
| --- | --- | --- |
| Original assessment, `e600349` | 134 | 41 |
| `main` at `0b1fe81` (before #170) | 161 | 14 |
| PR #170 / `main` since `1f1127f` | 175 | 0 |

**Not covered by the corpus** (from PR #170): Redis backends, HTTP routes and Docker networks (each has its own tests), a compromised host, and theft of the keys themselves.

## 5. Roadmap and fleet-plan status

| Workstream | Status at `4cd7bdb` | Claim boundary |
| --- | --- | --- |
| P2-A Low-Latency Authority Plane | Harness and baselines (#126), O(tail) audit read (#128), 10,000-identity cycle (#151), threaded tail-latency change (#157) | Measurements only; no SLO. The 100 ms exploratory target was missed at 4 / 8 threads before #157. |
| P2-B High Availability & Safe Degradation | Fault-injection lab (#127) | Single host; no multi-host partition, split-brain or RTO/RPO claims. |
| P2-A3 Audit integrity | Implemented (#129), mandatory in enforcement (#164), truncation / rewrite detection (#175) | See T-12 residuals. |
| Fleet identity plan F1 / F1b | Merged (#136, #137) | — |
| F2 Online revocation | Mostly merged (#179) | Signed registry bundle with rollback protection and the re-check at dispatch are open. |
| F3 Signed requests | Merged for agents and operators, all shipped pilots (#177, #180, #181) | A compromised agent signs as itself; no proof-of-possession beyond the key file. |
| F4 Enforcement profile | Largely merged (#155, #156, #164, #176) | Applies to enforcement mode only. |
| F5 Per-agent ESCALATE hand-off | No pull request in this range targets it | Not assessed here. |
| F6 Owner-scope aggregate budgets | Open | — |
| F7 3,000-principal adversarial validation | Open | #151 is a performance benchmark, not the adversarial validation the plan defines. |
| Tenant-bound embedded coordinators (egress proxy, `main.py`) | Open (named residual of F1b) | Each serves one tenant per deployment. |
| P3 Privacy / ZKP | Not started | — |
| Enterprise evidence (third-party review, partner receipts, key custody, authenticated time) | Not started | Required before any certification-style claim. |

## 6. Suggested next order

1. **T-04 authenticated time** remains the oldest open P0 evidence gate from Roadmap v1.2.
2. **T-12 / T-08 gaps on the separate runtimes:** the integrity monitor for `main.py` and the egress proxy; tenant-bound embedded coordinators.
3. **F2 completion:** signed registry bundle with rollback protection; credential re-check at dispatch.
4. **F6 and F7:** owner-scope aggregate budgets; the 3,000-principal adversarial validation.
5. **Independent review** of the threat register against the code, so that statuses can move to `CLOSED (evidence-linked)`.

## 7. Verification performed for this addendum

Against `main` at `4cd7bdb`, in a local Linux container (Python 3.12, real local Redis):

- **Tests named in sections 2–3** (29 files under `tests/`, from `test_audit_integrity.py` to `test_f1b_runtime_identity_http.py`): **1803 passed**, 0 failed, 0 skipped.
- **Red-team corpus:** `pytest redteam/attacks` **184 passed**; `make_results.py --check`: **175 attack cases, 0 got through**.
- Container, Docker-compose and framework-adapter jobs were not re-run here; their status is the CI of the respective pull requests.

No runtime code was changed to produce this record. **Canonical execution rule:** no independently verified authority → no execution.
