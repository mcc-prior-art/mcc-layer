# CLAUDE.md — MCC-Core / AXLOGIQ

## Project Identity

**Repository:** `mcc-prior-art/mcc-layer`  
**Organization:** AXLOGIQ Inc. (Delaware C-Corp)  
**Founder/Architect:** Alexandr Ponomariov (AX)  
**Purpose:** Public prior art record + reference implementation of MCC-Core — execution governance infrastructure for autonomous AI systems.

-----

## Core Doctrine

> **“Intent is not authority. Execution requires a verified decision.”**

The canonical four-line formula — never deviate from this wording:

```
The model proposes.
MCC-Core decides.
The gate enforces.
The audit chain records.
```

MCC-Core is **not** AI safety tooling.  
MCC-Core is **architectural maturity infrastructure** — the missing layer between AI agent intent and real-world execution.

-----

## Decision Logic

Four verdicts. No others.

|Verdict    |Meaning                                            |
|-----------|---------------------------------------------------|
|`ALLOW`    |Execution authorized, token signed                 |
|`DENY`     |Execution blocked, gate closed                     |
|`ESCALATE` |Requires human authorization before execution      |
|`CONSTRAIN`|Execution permitted within modified parameters only|

**Default behavior: fail-closed.** If MCC-Core does not issue a signed ALLOW token, the gate does not open. Ever.

-----

## Architecture

```
AI Agent → [Intent/Action Request]
              ↓
         MCC-Core
         ┌─────────────────────────────────┐
         │  Policy Evaluation Engine        │
         │  Ed25519 Decision Token Signing  │
         │  Nonce Registry (replay protect) │
         │  Revocation List Check           │
         └─────────────────────────────────┘
              ↓
         Execution Gate (fail-closed)
              ↓
         Append-Only Hash-Chain Audit Log
```

**Vertical products built on MCC-Core:**

- `MCC-I` — Infrastructure / Cloud
- `PayGuard AI` — Financial transaction governance
- `ProcureGuard AI` — Procurement governance
- `MCC-R` — Robotics
- `MCC-H` — Healthcare (future)

-----

## Technical Stack

**Language:** Python  
**Version:** v1.10.1-stable-professional  
**Signing:** Ed25519 (asymmetric) — not HMAC. Do not introduce HMAC references.  
**Audit log:** Append-only hash-chain with `fsync` on every write  
**Replay protection:** Redis-backed nonce registry  
**Policy:** `PolicyBundle` with hash verification  
**Serialization:** Canonical (deterministic field ordering before signing)

-----

## Naming & Terminology Rules

- Repository name: `mcc-prior-art` (not `mcc-prior-auth` — watch for this typo in footers/exhibits)
- Product name: **MCC-Core** (hyphenated, capital M, C, C)
- Company: **AXLOGIQ** (all caps)
- Signing: **Ed25519** — never write “HMAC” unless explicitly discussing a legacy comparison
- “Multi-Context Consensus” — do not expose in marketing without corresponding code implementation

-----

## Brand / Visual

|Token       |Value                                                              |
|------------|-------------------------------------------------------------------|
|Deep Indigo |`#0A0F1A`                                                          |
|AX Cyan     |`#00B8DB`                                                          |
|Primary font|Eurostile Next Bold (headings), Inter (body), JetBrains Mono (code)|

-----

## Positioning (LinkedIn / Public)

Primary positioning statement:

> **“Execution governance is not post-factum approval.”**

Secondary hook (Cowork context):

> **“Cowork executes. MCC decides whether it can.”**

Target audiences by product:

- **PayGuard AI** → CFO, Head of Risk, AML/Compliance officers
- **ProcureGuard AI** → CPO, Head of Procurement
- **MCC-I** → CTO, Head of Infrastructure
- **NIW case** → Framing: national interest infrastructure standard, analogous to TCP/IP / TLS

-----

## What This Repo Is

1. **Prior art record** — timestamped public documentation of MCC-Core architecture, published April 22, 2026
1. **Reference implementation** — Python codebase with 20+ tests demonstrating the governance layer
1. **Doctrine repository** — MCC-Core Doctrine Lines v1.0, four-role governance formula, Mermaid architecture diagrams

When editing docs or code, treat this repo as a **legal and commercial artifact**, not just a codebase.

-----

## Code Conventions

- All decision tokens must be Ed25519-signed before returning
- Gate functions must be **fail-closed** — default `DENY` on any exception
- Audit log entries must be written with `fsync` — no buffered writes
- Nonce must be checked before policy evaluation — reject replays early
- `PolicyBundle` hash must be verified on load — reject tampered bundles
- Tests must cover: ALLOW, DENY, ESCALATE, CONSTRAIN paths + replay rejection + revocation

-----

## Do Not

- Do not add dependencies without explicit approval
- Do not change the canonical four-line formula wording
- Do not use “HMAC” in signing-related code or docs
- Multi-Context Consensus 3/3 is now implemented in code (`src/mcc_core/consensus.py` — N-of-M signed evaluator votes, `docs/MULTI_CONTEXT_CONSENSUS.md`); referencing it is unblocked. Keep all claims aligned with the actual N-of-M implementation — do not over-state beyond what the code does
- Do not soften the fail-closed default — it is a design principle, not a configuration option

-----

## Forward Architecture Rules

Mandatory invariants for work that has **not** landed yet. They exist so future
extensions widen the system through the correct layer instead of bypassing the
governance boundary. Do not violate these even if a task seems to ask for it —
flag the conflict to AX first.

### 1. MCP Adapter Boundary

MCP (Model Context Protocol) may be added later **only** as an ingress adapter /
ecosystem entrypoint. It is a client surface, not an authority.

- MCP must **not** become an execution authority.
- MCP must **not** introduce its own executor.
- MCP must **not** call external upstream services directly.
- Any future `integrations/mcp/` code must reach execution **only** through
  `MccClient` / the MCC Gateway / the governed contract — the same boundary the
  VoltAgent and reference-agent integrations already use.

```
MCP Client / Tool Call
        ↓
MCP Adapter (ingress only)
        ↓
MCC Gateway / governed contract
        ↓
Policy / Authority / Decision
        ↓
Execution Gate
        ↓
Governed Executor
        ↓
Receipt + Audit
```

- `integrations/mcp/` must ship with a **static CI guard** modeled on
  `tests/test_mcc_agent_no_direct_egress.py`. The guard must fail on:
  - imports of `egress_proxy.executor`
  - use of `HTTPEgressExecutor`
  - direct HTTP clients used for upstream execution
  - any direct upstream-execute method that bypasses the MCC Gateway

### 2. Real-Clinic / PHI Compliance Gate

Mock clinic workflows (the AXFlow pilot) are **not** real-clinic production
workflows. Introducing a real clinic, real patient data, or PHI is a **separate
milestone gated on compliance**, never an ordinary product PR.

- Before any real clinic / real patient data / PHI is introduced, MCC-Core must
  pass a dedicated compliance gate covering: PHI, GDPR/HIPAA-like handling,
  consent, retention, deletion / right to erasure, legal responsibility, and
  clear production disclaimers.
- Clinical or diagnostic requests remain **denied by design**.
- Raw `patient_request`, raw payload, or PHI must **not** be written directly
  into the append-only audit hash-chain. (Append-only immutability conflicts
  with GDPR-style erasure rights if raw PHI is recorded directly.)
- Required future architecture **before** any PHI:
  - the audit chain stores only hash / token / redacted fields;
  - raw patient data lives in separate, deletable storage;
  - consent and retention rules govern that storage;
  - the audit proves *what* happened without exposing *who* it happened to.
- Until that gate passes, AXFlow is presented only as a clinic revenue / booking
  **workflow simulator** — not medical advice, not a medical device, not
  production-certified.

### 3. G7 / NIW Evidence Track Separation

G7 evidence is a **legal / NIW evidence track**, not an engineering PR track.

- The engineering roadmap answers *what the system can do*; G7 evidence answers
  *how the system is proven for NIW / USCIS*. Keep them synchronized but never
  merged into one PR scope.
- Do not mix G7 / NIW evidence artifacts into product or engineering PR scope
  unless AX explicitly asks for it.
- PR titles, descriptions, and milestone wording used in NIW / expert materials
  must stay synchronized with the **actual** GitHub PR titles and contents — a
  mismatch between an exhibit and the real PR is a reviewable discrepancy.

-----

## Repository File Map

```
mcc-layer/
├── CLAUDE.md                                           ← this file
├── README.md                                           ← primary public prior art document
├── pyproject.toml           ← root distribution `mcc-core` (PR #40; extended PR #50): packages `mcc` facade + `mcc_adapter_sdk` + `mcc_protocol` + curated GOVERNANCE-FREE subsets of mcc_core (signing/version/__init__) & mcc_compliance (capability_profile/models/__init__); depends on mcc-client + cryptography + prometheus-client; optional [gateway]/[dev]/[release]; no governance logic
├── setup.py                 ← PR #50 narrow packaging correction: custom build_py ships ONLY the governance-free modules of mcc_core/mcc_compliance (excludes gate/authority/consensus/coordinator/mandate/audit/nonce/policy/velocity/idempotency/challenge/approvals/profiles/redis_client/core + compliance runner/reporting/program/registry/adapters/certification/protocol/cli). Metadata stays in pyproject
├── mcc/                     ← stable public import namespace (PR #40): thin facade re-exporting mcc_client unchanged (from mcc import MCCClient); no local decisions/transport/signing; py.typed; _version.py = single-source version (PR #41, pyproject dynamic attr)
├── RELEASING.md             ← PR #41 release runbook: Trusted Publishing (OIDC, no tokens), version bump, preflight, TestPyPI/PyPI, emergency yank, failed-release recovery
├── MCC-Core_Decision_Boundary_Doctrine_2026-06-02.md   ← doctrine (protected)
├── MCC-Core_Doctrine_Lines_v1_0_2026-06-02.md          ← doctrine (protected)
├── MCC-Core_Non-Post-Execution_Principle_2026-06-02.md ← doctrine (protected)
├── RUNTIME_DEPLOYMENT.md    ← production notes: signing key, env vars, fail-closed ops
├── main.py                  ← runtime: OPA adapter + Ed25519 decision tokens; does not start without MCC_SIGNING_KEY_PATH (dev opt-in MCC_ALLOW_EPHEMERAL_SIGNING_KEY) nor with a policy file other than MCC_POLICY_EXPECTED_HASH; R2: _payment_amount_violation validates send_payment amounts BEFORE any policy engine (OPA or local fallback); OPA adapter treats unserializable input as DENY; the /evaluate idempotency cache is keyed by (tenant, principal, key) and bound to a digest of action+resource+args -- same key, different operation = audited DENY (IDEMPOTENCY_KEY_CONFLICT), never the cached token
├── mcc.yaml                 ← declarative policy reference (thresholds = rego canon)
├── policies.yaml            ← declarative policy reference (thresholds = rego canon)
├── requirements.txt         ← runtime deps (incl. cryptography for Ed25519)
├── requirements-dev.txt     ← dev deps (pytest)
├── Dockerfile / docker-compose.yml
├── audit.jsonl              ← hash-chain audit log (genesis 2026-04-22)
├── test_vectors.json
├── .github/
│   └── workflows/
│       └── mcc-runtime-ci.yml ← CI: pytest + MCC invariant checks
├── src/
│   └── mcc_core/
│       ├── core.py            ← decision engine: ALLOW/DENY/ESCALATE/CONSTRAIN → signed token
│       ├── gate.py            ← fail-closed execution gate; requires the action AND payload being executed (OPERATION_REQUIRED); a nonce record never expires before its token
│       ├── governed_client.py ← GovernedMCCClient + OperatorConsole + GovernedResult: the governed runtime the egress proxy and mcc_agent embed (authority → signed token → EnforcementCoordinator; integrity monitor at issuance + dispatch, bind_tenant, credential_id in the token). Moved from examples/governed_agent/mcc_client.py (now a re-export for the demos) 2027-01-01; authority is REQUIRED (no silent default_demo_authority() fallback -- ValueError; demos/tests pass it explicitly). In enforcement mode the demo policy_hash/audience/tenant_id (DEMO_POLICY_HASH/DEMO_AUDIENCE/DEMO_TENANT_ID, omitted or given) refuse construction (EnforcementConfigError); reference mode keeps them as defaults. NOT in the mcc-core wheel
│       ├── proposed_action.py ← ProposedAction (frozen; credential_id set only by the trusted service boundary) + the small Agent that builds it. Moved from examples/governed_agent/agent.py (re-export). NOT in the mcc-core wheel
│       ├── execution_authorization.py ← the executor's own check of the signed token (key, audience, policy, time, exact action+payload, once per process); VerifiesAuthorization mixin used by HTTPEgressExecutor + OutboundHTTPExecutor, bound once by GovernedMCCClient; no verifier = refuse
│       ├── audit.py           ← append-only hash-chain log (fsync on every write); P2-A2: _read_last_entry() backward-seeks via _tail_last_nonblank_line() (O(tail), not O(file size)) instead of a full forward scan -- same lock, same re-read-under-lock, same fail-closed/rollback/AuditCorruptionError semantics; verify_chain() unchanged (full scan by design, see docs/AUDITLOG_OPTIMIZATION.md); P2-A3 adds exactly one new public method, verify_chain_safe() (verify_chain() inside the SAME inter-process lock append() uses) -- append()'s own hot path untouched; <path>.head records where the log ends: append() and verify_chain() refuse a log that no longer holds that record; verified_head_safe(anchor) lets audit_integrity check against the head it keeps in its registry
│       ├── audit_integrity.py ← P2-A3: Automated Audit Integrity & Fail-Closed Enforcement (docs/AUDIT_INTEGRITY_ENFORCEMENT.md) -- required_integrity_monitor()/integrity_refusal()/audit_integrity_required() wire the SAME monitor into the gateway, main.py (MCC.evaluate first statement + GovernancePipeline coordinator; /health audit_integrity) and the egress proxy (GovernedMCCClient before each token signing + its coordinator; /ready checks.audit_integrity), each with its own Redis key (integrity / integrity:main / integrity:egress); UNVERIFIED/VERIFYING/HEALTHY/UNHEALTHY state machine; AuditIntegrityMonitor (startup + periodic verify_once() via verify_chain_safe(), explicit ONE-TIME trusted-bootstrap policy, freshness-grace staleness); dual-backend IntegrityStateRegistry (InMemory + Redis, monotonic-generation CAS, no silent fallback) mirroring nonce/challenge; enforced at two independent boundaries (GovernanceService._integrity_gate at issuance, EnforcementCoordinator.enforce()'s first statement at dispatch) via MCC_REQUIRE_AUDIT_INTEGRITY, both opt-in/backward-compatible (default None). Hardening round (independent review): durable one-way mark_initialized()/is_initialized() bootstrap latch + zero-delay prev_hash fast path (journal deletion/truncation AFTER initialization never re-accepted as a fresh bootstrap, regardless of allow_empty_bootstrap); AuditLog.genesis_fingerprint_safe() + registry log_identity field (current_state() fails closed on a cross-worker audit-log identity mismatch -- no blind inheritance of another worker's HEALTHY for a different log); reset_connections_for_new_event_loop()/RedisIntegrityStateRegistry.aclose() (closes a real cross-event-loop Redis-client reuse bug between build_governance_service()'s throwaway startup asyncio.run() and the real server loop); current_state() no longer gates on the local _verifying flag (VERIFYING is diagnostic-only via verification_in_progress -- a routine periodic pass no longer blocks gating while a prior HEALTHY result is still fresh). Second hardening round: AuditLog.physical_identity_safe() (device+inode) as the PRIMARY cross-worker identity signal (a content fingerprint alone cannot distinguish two genuinely different files cloned from the same initial record); set_if_newer's write-path identity veto (both backends) rejects a conflicting write OUTRIGHT, independent of generation ordering -- a worker whose own write is vetoed resolves its own pass to UNHEALTHY too. Third hardening round: a durable, GLOBAL, one-way identity-conflict latch (atomic with the veto itself -- a sibling `<key>:conflict` Redis key / in-memory boolean) closes the residual gap where only the "losing" worker was blocked -- current_state() now checks this latch FIRST, unconditionally, so the worker whose write established the identity FIRST is also correctly blocked once a conflict is detected, regardless of race ordering; never cleared automatically (same explicit out-of-band recovery as the second round, extended to clear this key too)
│       ├── agent_signature.py ← signed agent requests (verify only): MCC-Agent-Signature header over audience, method, path+query, body hash, time and a one-time id; ASGI middleware + resolve_caller used by gateway, egress proxy, main.py and the proposal APIs; an agent registered with public_key has no bearer key; MCC_AGENT_SIGNATURE_AUDIENCE, MCC_REQUIRE_SIGNED_AGENTS; the same middleware (AgentAuthMiddleware) asks the shared list of revoked agent credentials on every bearer or signed agent request, uncached, unreadable = 503; an unreadable clock is 503 too (F7; was 401). Agents sign with mcc_client/request_signing.py
│       ├── operator_signature.py ← operators that sign (MCC-Operator-Signature, own statement type) instead of the shared X-Operator-Key: registry MCC_OPERATOR_CREDENTIALS_CONFIG, middleware, one install per app for gateway + egress proxy; refuses a shared key next to it and anyone registered as agent and operator; approval_decision audit records carry `operator`
│       ├── nonce.py           ← replay protection: RedisNonceRegistry (multi-instance) + InMemory; env-selectable, no silent fallback; consume_or_raise raises NonceStoreUnavailable on a store that cannot answer (consume keeps returning False -- the gate's contract), used by signed-request checks (503 AGENT_SIGNATURE_STORE_UNAVAILABLE instead of REPLAYED); InMemory drops expired entries via an expiry heap (O(log n), was a full scan per call)
│       ├── idempotency.py     ← business-operation idempotency: RESERVED/EXECUTED/FAILED lifecycle, Redis+InMemory, fail-closed
│       ├── velocity.py        ← atomic velocity/aggregate limits (count, cumulative amount, new destinations); anti-splitting
│       ├── profiles.py        ← domain-neutral ActionProfile + PaymentProfile + InfraProfile + RoboticsProfile (canonical payload + auth_claims)
│       ├── coordinator.py     ← EnforcementCoordinator: F2: optional credential_revocations (bound to the auth middleware's list by governance_api._mount_identity and egress build_app) re-checks the token's auth_claims.credential_id immediately before dispatch ownership (REVOKED/unreadable → BLOCKED, released); a-h order (gate→[require_consensus]→[challenge-consume]→revocation→approval-consume→idem→velocity→audit→execute→finalize); P2-A3: optional integrity_monitor (default None) checked as enforce()'s VERY FIRST statement -- the dispatch-boundary fail-closed audit-integrity gate, independent of GovernanceService's own issuance-boundary gate; F1: bind_consensus_tenant (set by GovernanceService/build_governance_service) re-verifies votes + consumes challenges against the token's signed tenant
│       ├── mandate.py         ← signed, revocable mandates: issue/verify (fail-closed), MandateAuthority, revocation registry (Redis+InMemory); V05: issue_mandate(tenant_id=) signs a tenant claim; mandate_tenant_error (pure, total) + MANDATE_TENANT_STRICT (default) / MANDATE_TENANT_LEGACY ('legacy-unscoped', explicit server-side only, NO isolation for claimless mandates) -- GovernanceService(mandate_tenant_mode=, else MCC_MANDATE_TENANT_MODE, default strict) enforces it on both mandate-consuming routes after signature verification, before any token/reservation/audit/actuator; R3: MandateVerifier rejects an invalid/non-object constraints claim as MALFORMED_MANDATE_CONSTRAINTS (issue_mandate itself still signs anything -- verification is authoritative); R1: approval_binding_from_mandate derives the approval binding from the SIGNED claims (all-or-nothing, single_use required) and MandateAuthority surfaces it on the decision; GovernanceService.execute_with_mandate enforces action/exact-final-payload/transaction binding + always binds approval_id into the token (coordinator consumes single-use), so approval-minted authority is bound on every route
│       ├── delegation.py      ← Verifiable Delegation & Intent Binding: owner-signed Delegation (exact purpose/action/resource/recipient/currency/amount/tenant/consent_ref binding; dedicated owner trust root, never merged with mandate-issuer/agent keys); DelegationVerifier (fail-closed, binary) + DelegationAuthority (ALLOW/DENY only, never clamps); delegation_velocity_limit/descriptor (reuses VelocityRegistry, scoped by delegation_id, window spans the grant's own validity); F6: DelegationOwnerBudgets/owner_budgets_from_env (MCC_DELEGATION_OWNER_BUDGETS_CONFIG, strict load) -- one cumulative budget per (tenant, owner, purpose, currency) shared by all of an owner's delegations; GovernanceService.execute_with_delegation(agent=) requires the authenticated agent = actor (recipient binding), reserves delegation then owner budget (released on BLOCKED), refuses a delegation with no matching budget; enforcement with delegation enabled requires the file
│       ├── approvals.py       ← ESCALATE loop: ApprovalService + state machine + single-use signed approval mandate (Redis+InMemory); V05: approve() signs the request's tenant_id into the approval mandate; consume(tenant_id=) refuses another tenant's approval (TENANT_MISMATCH) without consuming it -- the coordinator passes the signed token tenant; R3: request() rejects invalid constraints (ConstraintError), approve() refuses a stored record with invalid constraints; operator review: review() returns the full stored operation + review_digest, approve(review_digest=) raises ApprovalReviewError on a wrong (or required-but-missing) digest, requested TTL capped (MCC_APPROVAL_MAX_TTL_SECONDS, ApprovalTTLError), MCC_APPROVAL_REQUIRE_REVIEW (default on in enforcement mode without an AuthorityPolicy), optional audit chain records approval_decision before minting; request limit per tenant+actor (MCC_APPROVAL_MAX_REQUESTS / _REQUEST_WINDOW_SECONDS, ApprovalRequestLimitError)
│       ├── consensus.py       ← Multi-Context Consensus: N-of-M independent Ed25519-signed evaluator votes (pre-token authority step + mandatory enforcement; binds action/actor/payload/resource/policy_hash/nonce; F1: optional signed tenant_id, REQUIRED when the verifier is given one -- the gateway always passes it)
│       ├── challenge.py        ← consensus challenge: gateway-issued one-time nonce; single-use TTL-bound ChallengeService + registries (Redis+InMemory); consumed once before actuation (clients never generate the nonce); F1: record carries tenant_id + authenticated principal_id; challenge_identity_error (pure, total); consume(tenant_id=) -- a tenant-scoped challenge is never consumable by an unscoped consumer
│       ├── deployment_mode.py ← MCC_DEPLOYMENT_MODE (reference/enforcement); enforcement startup guard: EnforcementConfigError + api_key_problem/service_key_problems/refuse_development_settings, called by gateway/app.py, gateway/governance_api.py (approver key), main.py and egress_proxy/runtime.py (each owns its enforcement_problems); refuse_legacy_isolation: legacy-shared-key / legacy-unscoped refused where the mode is selected (agent_identity_mode_from_env, _mandate_tenant_mode_from_env, GovernanceService), so every service honouring them refuses. NOT in the mcc-core wheel
│       ├── policy.py          ← PolicyBundle with hash verification
│       ├── authority.py       ← config mandate registry + action→authority→verdict (the formula in code); R2: _constraint_violations/apply_constraints (shared by MandateAuthority AND AuthorityModel) reject NaN/±inf values and bounds, and negative values under a max_<f> with no explicit min_<f> (implicit 0 floor); non-finite/negative values are never clamped into compliance → DENY; R3: constraint_errors/validate_constraints/ConstraintError define the ONE supported constraint contract (exact lowercase max_/min_/allowed_ + dotted [A-Za-z0-9_-] field path + typed bounds; min>max unsatisfiable) -- an invalid set is never evaluated or clamped: violations in _constraint_violations, no-op in apply_constraints, explicit DENY in AuthorityModel.evaluate (regardless of on_violation), refused at MandateRegistry load; R3 follow-up: _representable_finite makes _finite_number/_json_scalar TOTAL (an int beyond the double range, e.g. 10**400, is UNSUPPORTED -> rejected, never OverflowError) and _show bounds numeric repr in messages; shared by delegation.py + profiles.py (payment/robotics/infra canonicalization)
│       ├── client_tls.py      ← TLS client contexts read once, not once per request: cached_context(key, paths, build) reuses a context while the files it was read from are unchanged (replaced roots apply on the next request, unreadable ones refuse); httpx_client_context() for the gateway / receipt-verifying / pilot upstreams and the OPA client. Checks unchanged; still one connection per execution. Egress proxy: secure_transport.shared_ssl_context, only without per-hop CA or client identity (those never share a context). NOT in the mcc-core wheel
│       ├── trusted_time.py    ← T-04: LocalTimeSource / RedisTimeSource (Redis TIME, each sample checked for round trip, skew, rollback; one async client per event loop via client_factory, so a sample in the throwaway startup loop no longer breaks the server loop); trusted_time_source_from_env (MCC_TIME_TRUST_BACKEND local|redis; enforcement refuses local). The gateway, egress proxy (GovernedMCCClient(time_source=)) and main.py pass ONE clock to every time check. Shared reference, not authenticated UTC (docs/TRUSTED_TIME.md)
│       ├── registry_bundle.py ← F2: signed registry bundles -- the agent/operator registries as {bundle:{format,kind,version,issued_at,registry},signature} signed with the operator's Ed25519 provisioning key (service holds only MCC_REGISTRY_BUNDLE_PUBLIC_KEY); kind signed (no agents↔operators swap); rollback refused against a high-water mark per (kind, key) (MCC_REGISTRY_VERSION_BACKEND redis|memory, atomic Lua max; a refused bundle never moves it; store error → refuse); enforcement requires a bundle + redis; reference accepts a plain registry, never an unverified bundle. Used by AgentCredentialRegistry.from_file and operator_registry_from_env. Startup-only: revocation on running services stays the shared list. NOT in the mcc-core wheel
│       ├── action_name.py     ← R4: the action-name contract (dot-separated ASCII [A-Za-z0-9_-] segments, leading letter/digit, ≤128 chars); action_name_error (total) / validate_action_name / ActionNameError / action_endpoint_url ({base}/{action}, validated, never encoded/stripped). Enforced by GovernanceService (every execute route + _run, before authority/token/reservation/audit/actuator → INVALID_ACTION_NAME), POST /approvals + ApprovalService.request (422 / ValueError, no record), and each URL-building sink (_httpx_upstream, receipt_verifying_upstream, OutboundHTTPExecutor) before any connection. NOT in the mcc-core wheel (setup.py allowlist)
│       └── signing.py         ← Ed25519 token signing/verification
│   └── mcc_evidence/          ← Governance Evidence Bundle Core (PR #42): observational, downstream of decision/gate/audit; NO executor/gate/nonce/actuator/transport imports. Reuses mcc_core.signing (canonical/sha/verify_token) + audit-linkage recompute
│       ├── schema.py          ← versioned bundle schema (mcc-evidence/1) + structured VerificationResult (integrity_valid/signer_verified/signer_trusted/authority_evidence_verified/overall_status) + EvidenceStatus (VERIFIED/DENIAL_VERIFIED/INTACT_UNTRUSTED_SIGNER/INVALID/UNSUPPORTED_SCHEMA)
│       ├── export.py          ← export_bundle: fail-closed, deterministic dir or .tar.gz; ALLOW carries signed token+receipt, DENY never fabricates a receipt; refuses inconsistent evidence
│       ├── verify.py          ← verify_bundle: offline; digests + manifest↔token bindings + audit-chain recompute + signature (trusted key) + exec/denial consistency; never mutates/executes
│       └── cli.py / __main__.py ← python -m mcc_evidence verify <bundle> (JSON + human; exit 0 VERIFIED/DENIAL_VERIFIED, 1 INTACT_UNTRUSTED_SIGNER, 2 INVALID, 3 UNSUPPORTED_SCHEMA); read-only, no network. NOT in the mcc-core wheel (PR #41 contract intact); extraction seam for a future standalone mcc-evidence dist
│   └── mcc_compliance/         ← Integration Contract Compliance & Certification Suite (PR #44): observational, downstream; NO new authorization/execution/bypass. Certifies an adapter vs a contract version through ONE framework-neutral boundary, driving a REAL in-process governed stack + ground-truth cross-checks. Reuses mcc_core.signing (digests/fingerprint) + mcc_client.contract (CONTRACT_VERSION/error taxonomy). Fail-closed. NOT in the mcc-core wheel
│       ├── protocol.py         ← framework-neutral ComplianceAdapter boundary (describe→AdapterMetadata, run_scenario→AdapterOutcome) + AdapterContext; experimental/internal
│       ├── models.py / registry.py ← result models + stable ComplianceErrorCode taxonomy; strict fail-closed vector-manifest load (dup-id/unknown-type/unsupported-version rejected, no implicit fallback) + adapter registry
│       ├── runner.py / certification.py ← deterministic runner (real stack, ground-truth receipts+audit cross-check, replay probe) + fail-closed certification (all mandatory must pass; % informational) + stable fingerprint (excludes timestamp)
│       ├── reporting.py / cli.py / __main__.py ← JSON + Markdown + certification.json (no secrets/paths); python -m mcc_compliance certify --adapter <a> --contract-version <v> (exit 0 CERTIFIED / 1 NOT_CERTIFIED / 2 ERROR)
│       ├── adapters.py         ← conforming reference + voltagent adapters (SAME generic boundary; no special-case). VoltAgent = conforming reference INTEGRATION, not the reference specification
│       ├── program.py          ← Certified Adapter Program (PR #46): certify(adapter, contract_version)→CertificationResult derived SOLELY from the compliance result (no self-attestation, no wall-clock); deterministic evidence_digest (sha256 over adapter id+version/contract/vector-set/ordered scenarios/invariants/status); build_manifest/verify_manifest for certifications/manifest.json (regenerate+canonical-compare→tamper/stale/regression detection); link_capability_profile (PR #47 trust-ladder linkage, report-only). No governance/Gate/signing/network
│       ├── capability_profile.py ← Governance Capability Profile (PR #47): DECLARATIVE, framework-neutral, versioned. validate_profile (pure-Python schema+semantic, fail-closed; stable ProfileErrorCode) + canonicalize_profile/profile_digest (reuse mcc_core.signing). Vocabulary single-sourced from mcc_client.contract.REQUIRED_SECURITY_INVARIANTS (baseline) + closed optional set (escalation/constrain/evidence-bundle). "declared<validated<certified<authorized" never conflated; capability support ≠ execution permission. No runtime governance change
│       ├── vectors/v1/manifest.json ← 18 versioned golden vectors for contract v1.0 (IC-V1-*: allow/deny/constrain/escalate/malformed/no-auth/expired/replay/scope/actor/policy-hash/signature/tamper/bypass/audit/unknown-verdict/adapter-error); each maps to a normative invariant; immutable once released
│       ├── sdk_reference_adapter.py ← PR #51: SdkReferenceAdapter — reference mcc_adapter_sdk.Adapter (fixture, NOT a framework integration) expressing the four-verdict reference behaviour on the SDK; reuses reference_governed_agent.actions payload builder (identical proposals→identical verdicts). Purely translational
│       ├── sdk_bridge.py ← PR #51: SdkComplianceAdapter — the Adapter SDK is the CANONICAL certification ingress. Bridges any mcc_adapter_sdk.Adapter into the EXISTING ComplianceAdapter boundary (ONE engine, no 2nd pipeline): per vector, exercises the adapter's SDK surface via AdapterRunner+CanonicalIngressPipeline (evaluate through the governed mcc_client), then drives governed execution via the SAME governed path the reference agent uses (harness executes, not the adapter). Fail-closed; no gate/authority/signing imports
│       └── sdk_certification.py ← PR #51: stable API certify_sdk_adapter/run_sdk_certification/write_certification + deterministic docs (certification.json[schema-versioned] / evidence.json[report.stable_dict] / certification-report.md); reuses program.certify(include_timestamp=False) + reporting; NO wall-clock/random-ids/paths → byte-reproducible. Exposed via mcc_compliance.__init__; CLI `certify-sdk`
│   └── mcc_protocol/           ← Canonical Governance Protocol & Canonical Ingress Pipeline (PR #49): RECONCILED with PR #43 — ONE normative wire contract, no parallel hierarchy, no semantic drift. PROTOCOL_VERSION IS CONTRACT_VERSION; reuses check_version_compatibility + ContractErrorCode + mcc_client.Verdict/Decision + PR#47 capability vocabulary + mcc_core.signing (pure hash only). Pure in-process library; NOT a 2nd gateway/engine/auth path; NO gate/authority/consensus/executor/signing-authority imports. NOT in the mcc-core wheel
│       ├── proposal.py         ← CanonicalProposal: the normative governance REQUEST (additive — SDK had none). Full field set (contract_version/proposal_id/trace_id/correlation_id/adapter+framework identity/actor/principal/action/resource/scope/authority+policy+risk context/action_hash/nonce/issued+expires/payload/metadata). create() fills defaults; validate() fail-closed; action_hash is a proposal-integrity/trace hash (NOT the Gate's authoritative binding)
│       ├── decision.py         ← GovernanceDecision: response ENVELOPE that WRAPS (never replaces) mcc_client.Decision + Decision Token by reference; verdicts are mcc_client.Verdict; reason_codes ⊆ ContractErrorCode. from_decision(proposal, decision)
│       ├── version.py          ← PROTOCOL_VERSION == CONTRACT_VERSION; negotiate() delegates to check_version_compatibility (unknown major fails closed, no downgrade)
│       ├── registry.py         ← AdapterRegistry/AdapterDescriptor: INFORMATIONAL only (id/framework/version/supported protocol versions/capabilities[PR#47 vocab]/conformance ref); grants NO authority, no certification/trust decision. Distinct from mcc_compliance.registry (test-factory registry)
│       ├── pipeline.py         ← CanonicalIngressPipeline: the ONE mandatory in-process pipeline (schema→protocol→version-negotiation→adapter-registry→capability→enrichment→policy-context→routing), fail-closed throughout; reaches the gateway ONLY via an injected Router (mcc_client) — imports no gateway/gate internals; never authorizes/evaluates/signs
│       ├── observability.py    ← PipelineMetrics: bounded-cardinality Prometheus on an ISOLATED registry (requests/verdicts/failures[stage+code]/routing/latency/version usage); no payload/secret in labels; instrumentation only
│       └── errors.py           ← IngressStage + IngressError: NO new stable taxonomy — every failure classifies into ContractErrorCode (fail-closed to CONTRACT_FIELD_INVALID/INTERNAL_ERROR); stage is an observability label only
│   └── mcc_adapter_sdk/        ← Adapter SDK (PR #50): the small, stable, PUBLIC façade third parties use to build adapters WITHOUT importing gateway/gate/authority/policy/audit/runtime/signing internals. Thin over mcc_protocol; reuses CanonicalProposal/GovernanceDecision/pipeline/AdapterRegistry/Verdict/Decision/ContractErrorCode/capability vocab/version-compat + mcc_core.signing (pure hash only). Purely translational: NO authorize/allow/approve/execute/enforce/evaluate_policy/issue_token/sign_token. SHIPPED in the mcc-core wheel (curated, engine-free)
│       ├── metadata.py         ← AdapterMetadata: immutable, deterministic to_dict + reproducible digest, fail-closed; capabilities⊆PR#47 vocab; protocol+contract version reuse; unsupported→ContractErrorCode
│       ├── context.py          ← AdapterContext: immutable, canonical/deterministic, bounded extension (reject unserializable), NO secrets in repr()/evidence (only key names)
│       ├── adapter.py          ← Adapter ABC (describe/to_proposal/to_response + optional sample_request) + make_proposal helper (binds identity+context; fail-closed). Purely translational
│       ├── runner.py           ← AdapterRunner + AdapterRunResult: native→proposal→ONLY CanonicalIngressPipeline→GovernanceDecision→native; fail-closed (translation/pipeline/response failure→no native_response); preserves Decision/Token/Verdict; no bypass/authorize/execute
│       ├── registration.py     ← register_adapter + AdapterRegistration: reuses mcc_protocol.AdapterRegistry; informational only, dup-id/incompatible-version rejected, deterministic
│       ├── validation.py       ← validate_adapter + AdapterValidationReport: STRUCTURAL only (metadata/methods/version/serialization/proposal-production/registry); wording "structurally valid / SDK compatible / VALIDATION_PASSED" — NEVER certified/trusted/compliant/approved
│       ├── evidence.py         ← generate_adapter_evidence: deterministic, sanitized (no secrets/token/random ids/wall-clock), reproducible → artifacts/adapter-sdk/; DISTINCT from Compliance/Certification evidence
│       └── errors.py / _version.py ← AdapterSDKError (carries ContractErrorCode; fail-closed) + SDK_VERSION == mcc._version single source
│   └── mcc_agent/             ← governed agent pilot (proposes only; no executor/signing key/outbound HTTP)
│       ├── agent.py           ← GovernedAgent: goal→planner→submit→[ESCALATE approve]→AgentResult
│       ├── planner.py         ← DeterministicPlanner: goal→ActionProposal (credential-free; pilot goals)
│       ├── client.py          ← GovernanceClient protocol + EmbeddedGovernanceClient (reuses GovernedMCCClient + HTTPEgressExecutor + per-action pilot AuthorityModel); propose/decide/approve/execute
│       ├── models.py / errors.py ← typed ActionProposal/GovernanceOutcome/AgentResult + structured errors
│       ├── demo.py            ← runnable pilot: 9 scenarios (+ --verdicts four-verdict staged demo) vs a real loopback pilot-api + reproducible evidence
│       └── version.py         ← pilot release metadata (PILOT_RELEASE_NAME = "MCC-Core Pilot v0.1", PILOT_VERSION = "0.1.0-pilot")
├── pilot_api/                 ← the EXTERNAL pilot API the agent acts upon (separate service; deterministic state, /operations evidence, strict schemas; no governance)
│   └── app.py                 ← /leads /campaigns/{id}/budget /notifications /tasks /webhooks /operations /health
├── pilot_notify/              ← Real Governed Executor Pilot: mock notification service + receipt-verifying governed-executor adapter (EXECUTED only on a confirmed receipt matching payload+correlation_id; plugs into GovernanceService.upstream — no governance duplicated)
│   ├── service.py             ← mock external notification service (POST /send_notification -> receipt; /receipts; /health)
│   └── governed_upstream.py   ← receipt_verifying_upstream adapter (raises unless 2xx + received + correlation + payload-hash match -> fail-closed non-EXECUTED)
├── clinic_service/            ← AXFlow Clinic pilot (PR #38): mock external CLINIC service the governed executor calls (catch-all POST /{action_type} -> bound receipt; /health; reuses receipt_verifying_upstream — no governance duplicated)
│   └── service.py             ← records each clinic action, returns receipt (received + correlation_id + payload_sha256 + status); 8 known actions; reset/recorded helpers
├── gateway/                   ← the gate as an HTTP service
│   ├── app.py                 ← POST /evaluate; /verify; /export; mounts governance HTTP routes
│   ├── pilot_policy.py        ← hardcoded authority + velocity (PILOT_VELOCITY) config for the first pilot client; also the AXFlow clinic mandate/policies (clinic.book/message/discount[max 20%]/priority[max 1]; refund/complaint→ESCALATE; medical_advice_request→DENY)
│   ├── trust.py               ← multi-issuer trust set: Ed25519 public keys, rotation, disable/revoke, fail-closed startup
│   ├── governance_service.py  ← wiring (no decision logic): trust→authority→token→coordinator→audit→upstream; also execute_with_delegation (Verifiable Delegation: canonicalize→derive recipient/currency/amount from the canonical payload only→DelegationAuthority.authorize→atomic velocity reserve→token with max_exp=delegation.exp→coordinator run→release ONLY on BLOCKED); P2-A3: optional integrity_monitor (default None) + _integrity_gate() mirroring _attestation_gate, called before issue_token in execute_with_mandate/execute_with_delegation/execute_with_consensus -- the issuance-boundary fail-closed audit-integrity gate; V05 part 2: execute_with_mandate/execute_with_approval/create_approval take agent= (trusted AuthenticatedAgent); strict MCC_AGENT_IDENTITY_MODE (default) refuses an omitted/untrusted agent (AGENT_IDENTITY_REQUIRED/INVALID), principal≠actor (AGENT_PRINCIPAL_MISMATCH), signed subject≠principal (AGENT_SUBJECT_MISMATCH) -- before any token/reservation/approval consumption/audit/actuator
│   └── governance_api.py      ← thin HTTP: /mandates/*, /approvals/*, /trust/*; agent vs operator auth; strict schemas; build_governance_service also wires _build_delegation_verifier (MCC_DELEGATION_OWNER_TRUST_CONFIG → a DEDICATED owner TrustSet, disjoint from trust_set/consensus trust; unconfigured → delegation disabled, fail-closed)
│   ├── (registry lookups)     ← 2027-01-02: AgentCredentialRegistry indexes built once at load (credential ids, (tenant, principal) pairs, multi-tenant principals; key-hash dict lookup instead of comparing every stored hash) -- has_credential/is_registered_principal/authenticate/resolve O(1); _by_hash/_signers read-only after load; from_file gc.freeze()s registries ≥ 10k entries (a full GC walked 1M entries in ~300 ms). docs/REGISTRY_LOOKUP_PERFORMANCE.md (before/after 10k/100k/1M, p99 ≤ 5.5 µs at 1M; 100k mass revocation under load: 0 accepted after ack; next costs: audit append, Ed25519 verify, canonical JSON); benchmarks/registry_lookup.py, mass_revocation.py, profile_cycle.py, results/*.json
│   ├── agent_identity.py      ← F1b: thin re-export of src/mcc_core/agent_identity.py (moved so main.py's src-only image can import it; adds authenticate() multi-tenant lookup, from_key_map, principals_in_multiple_tenants, agent_registry_from_env, principal_binding_error; strict evaluate_identity_error refuses the shared key for EVERY identity). V05 part 2 + F1 (evaluate_identity_error, is_registered_principal): per-agent identity -- AgentCredentialRegistry (MCC_AGENT_CREDENTIALS_CONFIG; hashes only; strict fail-closed load: dup key/credential id, bad hash/status/fields refused) resolves X-API-Key → AuthenticatedAgent(tenant_id, principal_id, credential_id); agent_identity_error (pure, total); MCC_AGENT_IDENTITY_MODE strict (default) | legacy-shared-key (explicit, NO within-tenant impersonation protection). governance_api identity routes (POST /mandates/execute, POST /approvals, POST /approvals/{id}/execute, and since F1 /consensus/challenge|verify|execute) require a registered credential (shared tenant key → 403 AGENT_IDENTITY_REQUIRED; revoked/other-tenant → 403; unknown → 401); a shared mount key that is also registered refuses to mount. F1: gateway/app.py /evaluate (evaluate_caller_dep + enforce_evaluate_identity, reused by every harness) lets an agent key evaluate only as its own principal and (F1b) refuses the shared key for every identity (strict); /verify accepts either key (read-only). F1b also binds the egress proxy (actor = principal of a per-agent credential of MCC_EGRESS_TENANT_ID), main.py (tenant+principal from the credential; agent/<session_id> = principal; idempotency cache keyed by actor; since 2027-01-01 its GovernancePipeline coordinator is tenant-bound: challenges issued to (tenant, principal), votes carry tenant_id), the Pilot Execution API (ProposalRecord.principal_id; other principal → BINDING_CONFLICT / NOT_FOUND) and approvals (consume(actor_id=)). See docs/AGENT_IDENTITY.md
│   ├── agent_provisioning.py  ← V05 part 2 credential distribution: `python -m gateway.agent_provisioning` runs ONLY in the trusted provisioning boundary (Docker pilots: one-shot `agent-credentials-init`, root, network none) -- writes each principal's credential (mode 0400, chowned to that agent's uid) into THAT principal's own directory/volume and the registry with SHA-256 hashes only; reuses on restart, `--rotate PRINCIPAL`, refuses duplicate principal/shared dir/foreign credential; never prints keys. Agent side: load_agent_credential/agent_credential_from_env (fail-closed; refuses a provisioning map MCC_AGENT_API_KEYS in an agent's env); signing_keys= (a tool outside this package, which never handles private keys) gives each agent an Ed25519 key pair instead (registry holds public keys; bearer → signing replaced, the way back refused)
│   └── app.py /ready          ← readiness probe: Redis reachable + trust/verifier/signing loaded (fail-closed 503)
├── sdk/python/                ← supported, independently-installable Python client SDK (package `mcc_client` v0.1.0; pyproject + py.typed + README)
│   └── src/mcc_client/        ← MCCClient (evaluate→verdict; explicit governed execute), models (Verdict/Decision/…; unknown-enum rejected), transport (httpx; safe-only retries; typed errors), exceptions (full hierarchy). Client not policy engine; no local decisions/signing/bypass/direct-executor
│       ├── request_signing.py ← RequestSigner: signs each request with the agent's Ed25519 key, which may stay in a sidecar/TPM/KMS; not a top-level export (the public names are frozen); from_credential_file; OperatorRequestSigner for operators
│       └── contract.py        ← PR #43 normative layer (reconcile, NOT parallel models): CONTRACT_VERSION 1.0 + fail-closed check_version_compatibility; stable ContractErrorCode/ErrorCategory taxonomy mapped from the MCCError hierarchy; deterministic conformance_manifest() for PR #44. Pure (no I/O/network/authorization); reuses Verdict/Decision as the canonical models
├── pilot/                     ← supported pilot runtime package (thin surface; no governance logic)
│   ├── client.py              ← MCCGatewayClient: typed HTTP SDK (propose→verdict, approvals, consensus; governed /…/execute only)
│   └── outbound_executor.py   ← OutboundHTTPExecutor: the governed side effect (real POST; refuses unsigned/ungoverned)
├── egress_proxy/              ← enforced outbound HTTP egress proxy (enforcement adapter; embeds the runtime, no parallel engine)
│   ├── app.py                 ← POST /v1/http/execute + /v1/approvals/* + /health + /ready; build_app(settings) factory; four outcomes
│   ├── canonical_action.py    ← flat canonical HTTP action + hash_payload binding; reconstruct (query re-encoded; the rebuilt URL must canonicalize back to the authorized action, else refused); clamp-stable (no stale body hash)
│   ├── ssrf.py                ← destination safety: scheme/creds/port + loopback/link-local/multicast/private/CGNAT rejection; global-only default
│   ├── secure_transport.py    ← strict TLS context (+ in-memory CA / mTLS client identity via 0600 temp) + IP-pinned httpcore backend (SNI, peer-IP) + redirect validation/stripping
│   ├── credentials.py         ← governed credential references: scope binding, in-memory/env providers, typed redacted material; secrets resolved only in the executor
│   ├── executor.py            ← HTTPEgressExecutor: the ONLY outbound call (verified token; HTTPS-only; pinned TLS; per-hop credential resolution + mTLS; safe redirects; redacted audit)
│   ├── runtime.py             ← embeds GovernedMCCClient (bind_tenant=True: challenges issued to (tenant, actor), votes must carry the proxy's tenant_id, a foreign challenge refused before signing; EgressAuthorityModel = AuthorityModel + unlisted query parameter names, URL paths and JSON body fields denied for every identity (MCC_EGRESS_ALLOWED_QUERY_PARAMS / _PATHS / _BODY_FIELDS; paths and body fields: not set = any, refused in enforcement); registries-from-env; enforcement_problems also refuses MCC_EGRESS_TENANT_ID = the demo tenant)
│   ├── observability.py       ← instrumentation only (never decides): correlation ids, stable ErrorCode taxonomy + safe messages, redacted structured events, bounded-cardinality Prometheus Metrics (isolated registry), optional/no-op OTel span (export failures swallowed+counted)
│   ├── app.py /livez /metrics ← liveness (process-only) + Prometheus /metrics; /ready validates Redis+audit-durable+consensus+credential provider (fail-closed 503); X-MCC-Correlation-Id propagated
│   ├── refusal_limit.py       ← RefusalLimiter: at most MCC_EGRESS_MAX_REFUSALS refusals per principal and window (VelocityRegistry slots reserved before evaluation, released unless refused)
│   ├── config.py / models.py  ← EgressSettings (trusted config) + strict request/response schemas (HTTPExecuteResponse.error_code = stable ErrorCode)
├── deploy/
│   ├── observability/         ← operational assets: prometheus.yml (scrape), alerts.yml (audit/Redis/replay/consensus/credential/TLS/executor/DENY/readiness/telemetry), INCIDENT_RUNBOOK.md (detection→containment→recovery→evidence→rollback; RULE ZERO: never bypass MCC-Core)
│   └── pilot/                 ← pilot Docker Compose deployment (gateway + Redis + echo upstream)
│       ├── Dockerfile / docker-compose.yml ← fail-closed startup; health + /ready readiness gate
│       ├── .env.example / .gitignore ← API keys only; secrets/ + .env git-ignored
│       ├── generate_pilot_config.py ← generate signing/evaluator keys + trust configs (public keys only)
│       ├── provision_credentials.py ← agent-credentials-init of every pilot compose: gateway.agent_provisioning + Ed25519 key generation for agents (--agent) and operators (--operator); also used by generate_pilot_config.py; --evaluator DIR gives each consensus evaluator its own key and writes the gateway's consensus trust (public keys)
│       ├── pilot_driver.py    ← runbook driver: four verdicts + consensus execute over HTTP via the SDK
│       ├── echo_upstream.py   ← governed-but-external echo service for the demo
│       ├── Dockerfile.egress  ← egress proxy image (src+gateway+egress_proxy+examples)
│       ├── egress_agent.py    ← compose reference agent: proves direct egress blocked, governed egress works
│       └── RUNBOOK.md         ← deterministic: startup, config, each path, audit inspection, teardown
├── config/
│   └── trust.pilot.example.json ← pilot multi-issuer trust config example (public keys only)
├── policies/
│   └── mcc.rego               ← canonical policy source (OPA); R2: send_payment ALLOW/ESCALATE require is_number(amount), ALLOW also amount >= 0 (thresholds unchanged)
├── server/
│   └── app.py                 ← DEPRECATED legacy runtime (no decision tokens)
├── examples/                  ← demo scripts and execution profiles
│   ├── _demo_server.py        ← deterministic embedded-uvicorn lifecycle (DemoServer/DemoServers): server.started readiness + should_exit + bounded join + verify-not-alive; prevents the interpreter-finalization SIGSEGV (exit 139); daemon-thread termination never relied upon; free_port() (distinct random ports BELOW the ephemeral range, so no outgoing connection can take one before the server binds; the one helper every example/test uses)
│   ├── transaction_governance_demo.py ← live E2E over HTTP: idempotency dedup + cumulative ceiling through the gateway (/mandates/execute → EnforcementCoordinator → upstream)
│   ├── governance_http_demo.py ← live E2E HTTP: mandate execute/revoke + ESCALATE approve→single-use over the real gateway
│   ├── pilot_reference_integration.py ← reference: agent outbound HTTP via real runtime; ALLOW/DENY/ESCALATE/CONSTRAIN-re-consensus; no bypass
│   ├── enforced_egress_agent.py ← reference: outbound HTTP only via the egress proxy; four outcomes + replay/tamper/no-bypass over HTTP
│   ├── ticket_to_gate.py      ← offline demo: two duplicate remediation tickets → one review proposal → the remediation_pilot issuer/gate lab → one in-memory change (docs/TICKET_TO_GATE.md)
│   ├── reference_governed_agent/ ← framework-neutral reference governed agent (SDK-only; no framework, no direct execution route)
│   └── adapter_sdk/           ← PR #50 Adapter SDK examples: minimal_adapter.py (runnable full lifecycle: declare→translate→pipeline→decision→native→validate→evidence; no exec/creds/side-effects) + reference_http_adapter.py (the ONE migrated adapter — framework-neutral HTTP on the SDK, preserves GenericHttpAdapter behaviour)
│       ├── agent.py            ← ReferenceGovernedAgent: propose→evaluate→(approve)→governed execute→verify (mcc_client only)
│       ├── providers.py        ← ReasoningProvider: DeterministicProvider (default, offline) + OptionalLLMProvider (opt-in; failure→ProviderError, never a bypass)
│       ├── operator.py         ← Operator: ProgrammaticOperator (tests) + CLIOperator (human prompt) — decide only, never executes
│       ├── authorizers.py      ← ConsensusAuthorizer: obtains N-of-M evaluator votes for executable verdicts (gate still verifies)
│       ├── evidence.py         ← PR #43: agent_evidence/export_agent_evidence — the contract's Audit→portable evidence step; converts SDK Decision+ExecutionResult → mcc_evidence EvidenceInput (reuses PR #42; observational, no new logic)
│       ├── actions.py / models.py ← send_notification payload builder + NL parser; typed ProposedAction/AgentRunResult/ProviderError
│       ├── cli.py / _localstack.py ← CLI demo (four scenarios) + private in-process governed stack harness (not the agent)
│       └── README.md / Dockerfile ← package doc (invariants, quick-start) + self-contained demo image
├── integrations/
│   └── voltagent/            ← Real VoltAgent Governed Integration (first real third-party framework; reuses the PR #35 contract; NOT MCP)
│       ├── src/agent.ts / tools/governed-notification.ts ← VoltAgent Agent + the ONE governed tool (operator-less client; no direct external route)
│       ├── src/agent-credential.ts / approved-continuation.ts ← V05 part 2: the ONE per-agent credential file (MCC_AGENT_CREDENTIAL_FILE; fail-closed; refuses MCC_AGENT_API_KEYS; actor = provisioned principal) + the agent-side ESCALATE continuation (`pilot-cli|clinic-cli execute-approved`: this agent executes its own approved operation with its own key, correlationId reused as idempotency key, refuses another principal's escalation); the file may hold a signing key instead of a bearer key
│       ├── src/request-signing.ts ← RequestSigner (TypeScript side of mcc_client.request_signing; node:crypto only)
│       ├── src/mcc-client.ts / schemas.ts ← gateway-contract HTTP client + governed-path orchestration; strict zod proposal + trusted-identity binding; signs each request when the credential is a signing key
│       ├── src/model.ts / demo.ts / e2e-runner.ts ← provider config + deterministic offline model; runnable NL demo; Docker E2E runner (markers); e2e-runner runs ONE principal per container (notify-bot: ALLOW/DENY/CONSTRAIN; unknown: ESCALATE, executes its own approval) -- no operator key
│       ├── tests/            ← vitest: schemas/no-bypass (offline) + integration (spawns the REAL MCC stack); globalSetup launches mcc_side/testserver
│       ├── mcc_side/evaluator_quorum.py ← independent N-of-M evaluator quorum (holds keys; signs only executable decisions over the gateway's authoritative payload); V05 part 2: /vote also accepts a registered per-agent credential when MCC_AGENT_CREDENTIALS_CONFIG is set (tenant-level auth only); a signing agent sends the /evaluate request it signed for the gateway (evaluate_request), passed on unchanged after an exact match with the operation; the composes run it three times (evaluator-1..3), one key and one audience each
│       ├── mcc_side/generate_config.py / testserver.py ← evaluator keyset (+ optional persistent gateway signing key) + in-process real stack for the TS tests
│       ├── mcc_side/operator_cli.py ← pilot ESCALATE operator step -- APPROVE ONLY (V05 part 2): operator key only, never an agent credential, never /execute; refuses a state without a valid correlationId before /approve; hands the single-use mandate back as approval.json; `--watch` = approve-only sidecar (docker-compose.voltagent.yml). The escalating agent executes (approved-continuation.ts)
│       ├── src/pilot-cli.ts   ← pilot scenario runner (readiness-gated; one governed scenario per invocation; records ESCALATE state)
│       ├── src/clinic-schemas.ts / tools/clinic-action.ts ← AXFlow clinic (PR #38): strict zod clinic proposal + trusted-identity binding + the ONE governed clinic tool (delegates to governAction; no direct clinic call)
│       ├── src/clinic-model.ts / clinic-agent.ts / clinic-cli.ts ← deterministic offline patient-intent classifier + AXFlow clinic Agent + one-scenario runner (allow/deny/constrain/escalate; records ESCALATE state)
│       ├── src/interop-originate.ts ← PR #48e interoperability originator: runs the REAL native @voltagent/core Agent offline (deterministic model; reuses createDeterministicModel + schemas/buildProposal) whose tool CAPTURES the proposal (does NOT run the TS governed path) + prints it as JSON for the Python VoltAgentAdapter; explicit process.exit (VoltAgent keeps the loop alive). Governance stays on the shared Python→Gateway path
│       ├── docker/Dockerfile.mcc / Dockerfile.agent ← Python (gateway+quorum+notify+clinic+config) + Node (agent) images
│       └── README.md         ← integration doc: VoltAgent vs MCC boundary, verdicts, receipt verification, bypass prevention, diagram
│   └── armadin_red/          ← customer-side remediation ticket import (pilot, synthetic fixture, no vendor API): adapter.py maps an operator-allowlisted JSON export to review_remediation proposals and requires matching read-back; proposes only, as agent/remediation-import with its own per-agent credential; demo.py offline CLI
├── docker-compose.voltagent.yml ← VoltAgent CI E2E stack: agent-credentials-init → redis + mock-notification + gateway[consensus+receipt] + quorum + voltagent-agent (notify-bot) + voltagent-agent-unknown + approve-only voltagent-operator; one container per principal, each with only its own credential volume (ro)
├── docker-compose.pilot-voltagent.yml ← deployable VoltAgent pilot (persistent audit+config volumes, persistent gateway signing key, network-isolated agent) — distinct from the egress docker-compose.pilot.yml; V05 part 2: agent-credentials-init provisions per-agent volumes (agent-cred-notify-bot / agent-cred-unknown, ro in their own container only); agents get no shared/operator key; .env.pilot holds no agent key; env_file path overridable via MCC_PILOT_ENV_FILE
├── docker-compose.pilot-clinic-voltagent.yml ← AXFlow Clinic business pilot (PR #38): reuses the VoltAgent pilot patterns; mock clinic-service as the governed upstream; isolated project `axflow-clinic` + clinic-* volumes; agent has no network path to clinic-service
├── docker-compose.pilot.yml ← governed-agent pilot on the egress proxy (agent/crm, agent/intern, operator; CI: governed-agent-pilot-e2e.yml)
├── Makefile                  ← operator pilot commands (pilot-* + clinic-pilot-* : up/ready/allow/deny/constrain/escalate/approve/audit-verify/restart-check/demo/down)
├── .dockerignore             ← V05 part 2: keeps .env*/secrets/*.key/*.pem/credential files out of every build context and image
├── .env.pilot.example        ← pilot config template (git-ignored .env.pilot; no secrets; fail-closed defaults)
├── scripts/
│   ├── generate_signing_key.py ← Ed25519 key generator (PKCS8 PEM, mode 0600)
│   ├── generate_agent_credential.py ← V05 part 2: provision a per-agent credential (prints the raw key ONCE, stores only its SHA-256, atomic write, mode 0600) / --revoke <credential_id>; --operator for the operators' registry
│   ├── sign_registry_bundle.py ← F2 operator side: keygen (provisioning key PEM 0600 + public key file) / sign --kind agents|operators --version N (writes the bundle the service reads); never prints keys
│   ├── signed_request.py ← send one request signed with a credential file, --as agent|operator (the curl of the runbooks)
│   ├── compose_agents_e2e.sh  ← V05 part 2 per-principal compose E2E driver: up infra (incl. provisioner), wait healthy, run each agent container to completion; any agent failure fails (used by notify/reference/voltagent E2E workflows)
│   ├── release_checks.py       ← PR #41 release engineering (testable, no publish): inspect/validate wheel+sdist content contract, PEP 503 name normalize, PEP 440 check, PyPI/TestPyPI duplicate-version guard (200/404), manual-release input confirmation; CLI for CI
│   ├── redis_nonce_smoke.py    ← E2E: two gates share one Redis → cross-instance replay rejected
│   ├── redis_governance_smoke.py ← E2E: cross-instance idempotency dedup + aggregate ceiling on real Redis
│   ├── redis_mandate_smoke.py  ← E2E: cross-instance mandate revocation on real Redis
│   ├── redis_approval_smoke.py ← E2E: cross-instance single-use approval consume on real Redis
│   ├── redis_challenge_smoke.py ← E2E: cross-instance challenge issue + single-use consume on real Redis
│   ├── redis_governance_http_smoke.py ← E2E: cross-instance revocation + single-use through GovernanceService on real Redis
│   ├── smoke_stress.sh        ← stress harness: each affected demo x N runs; fails on exit 139 / hang / non-zero (no retries/masking)
│   └── smoke_test.sh
├── docs/                      ← architecture, security model, decision token spec
│   ├── MVP_GATEWAY.md         ← MVP: authority model, gateway service, the egress proxy, removal note for the first MVP interceptor
│   ├── TRANSACTION_GOVERNANCE.md ← the five protections: nonce, idempotency, binding, velocity, aggregate
│   ├── SIGNED_MANDATES.md     ← signed/revocable mandate spec: trust model, lifecycle, revocation, deployment
│   ├── AGENT_IDENTITY.md      ← V05 part 2: baseline reproduction (within-tenant impersonation via the shared key), identity contract, what it does NOT prevent (theft of an agent's own credential; no PoP), configuration, registry format, provisioning/rotation/revocation, migration, pilot wiring, trust boundaries (HTTP vs direct library callers), route coverage matrix, test/demo migration record
│   ├── proposals/FLEET_IDENTITY_HARDENING_PLAN.md ← PROPOSAL (not implemented; for AX review): fleet-wide agent identity hardening -- threat model + trust assumptions, current state (incl. VERIFIED consensus-path impersonation, open), Ed25519 request signatures, bounded revocation, atomic shared enforcement, authority-path inventory, deployment enforcement profile, ordered follow-up PRs F1-F7, reproducible 3,000-principal adversarial validation plan with proposed capacity targets + acceptance criteria
│   ├── VERIFIABLE_DELEGATION.md ← Verifiable Delegation & Intent Binding: owner-signed Delegation vs Mandate, dedicated owner trust root, exact-binding (never-clamped) verification order, atomic cumulative budget via VelocityRegistry, pre-existing coordinator velocity-release defect found+fixed by this work, STRIDE T-01/T-03/T-05/T-06/T-09 coverage table (fully/partially mitigated/open), architectural limitations, evidence needed for independent sign-off
│   ├── HA_SAFE_DEGRADATION.md ← P2-B High Availability & Safe Degradation: where globally-consistent state is actually required (nonce/revocation/budget/idempotency/dispatch-ownership), the tests/ha/ real-process fault-injection lab, the fault matrix with an explicit real-vs-simulated-vs-approximated column (STRIDE T-04/T-07/T-10/T-11), no src/ changes (pure evidence against the existing fail-closed contract), honest "Known limits" (no true multi-host partition, no Docker exercise, split-brain unproven, no RTO/RPO/SLO claims)
│   ├── FLEET_VALIDATION.md    ← F7: plan section 5 run on one host -- layer A 8,997,000 ordered pairs through the real identity checks (0 accepted); layer B 3+1 real gateway.app processes on one redis-server in enforcement mode, 11,570 attacks (impersonation, copied consensus/mandate/approval, cross-gateway replay, challenge/approval races, collusion k=2/5/20, shared velocity) with 0 unauthorized actuations counted at the external recorder; revocation under traffic, Redis kill, registry rollback at restart; load 50-1000 clients (capacity targets MISSED on a shared 4-vCPU host, overload fails closed, no duplicates); what did not run (containers, multi-host, managed Redis)
│   ├── AUDITLOG_OPTIMIZATION.md ← P2-A2 (production code change, unlike P2-A/P2-B): AuditLog._read_last_entry()'s O(n) full-file forward scan replaced by an O(tail) backward-seek read; exception-behavior parity (incl. the one disclosed scope narrowing -- historical non-last-line corruption no longer incidentally detected by the hot path, still caught by verify_chain()); differential equivalence test methodology (27 tests, old-vs-new over a fuzz corpus + bounded-bytes-read proof); real before/after measurements at 3 file sizes with commit SHAs (up to 473x read speedup, 33x end-to-end, raw-fsync floor unchanged); adversarial regression suite (10 tests: real concurrent processes, real SIGKILL crash/restart, corruption, storage errors, lock contention, stale cache); PASS/FAIL/NOT-PROVEN exit-gate matrix; §7's proposed-but-not-implemented integrity-verification control is now implemented -- see AUDIT_INTEGRITY_ENFORCEMENT.md
│   ├── AUDIT_INTEGRITY_ENFORCEMENT.md ← P2-A3: automated audit-chain integrity verification + mandatory fail-closed enforcement. UNVERIFIED/VERIFYING/HEALTHY/UNHEALTHY state machine; why periodic re-verification is REQUIRED (not optional) for HEALTHY to stay meaningful + honest detection-latency bound; explicit ONE-TIME trusted-bootstrap policy; dual-backend (InMemory/Redis, monotonic-generation CAS) multi-worker registry design + mechanically-checked shared-audit-log identity invariant; the two independent enforcement boundaries (issuance + dispatch) and why both are needed; MCC_REQUIRE_AUDIT_INTEGRITY config + fail-closed startup; "Hardening round" section (independent review follow-up): bootstrap-latch reuse fix, cross-event-loop Redis fix, cross-worker identity check, VERIFYING-no-longer-blocks-gating + disaster-recovery procedure; "Second hardening round": physical_identity_safe() (device+inode) as the PRIMARY cross-worker identity proof over a content fingerprint alone, write-path identity veto independent of generation ordering; "Third hardening round": the GLOBAL, one-way identity-conflict latch (atomic with the veto) -- closes the gap where only the worker whose write was vetoed got blocked, the "winning" worker now also blocked once ANY conflict is detected, regardless of race ordering; updated disaster-recovery procedure (must also clear the `<key>:conflict` key); honest Limitations section (incl. explicit NOT PROVEN by formal methods for the state machine)
│   ├── ESCALATE_APPROVAL.md   ← ESCALATE state machine + operator workflow + service boundary
│   ├── INFRA_PROFILE.md       ← non-payment (infrastructure) profile: domain neutrality demonstrated
│   ├── ROBOTICS_PROFILE.md    ← robotics profile: domain neutrality demonstrated a second time
│   ├── GOVERNANCE_HTTP_API.md ← HTTP API reference, trust config, rotation/revocation, auth boundary, threat model
│   ├── GOVERNANCE_EVIDENCE_BUNDLE.md ← PR #42: portable offline-verifiable evidence bundle — what it proves/does-not-prove, trust assumptions, structured status, ALLOW/DENY evidence, tamper detection, sensitive-data/retention, schema compatibility, operational limitations (NOT independently installable yet)
│   ├── INTEGRATION_CONTRACT.md ← PR #43: NORMATIVE framework-neutral integration contract (v1.0) — RFC-2119 language, pinned "spec is normative / existing models are the canonical implementation artifacts / adapters incl. VoltAgent conform but do not define it", Mermaid sequence diagram, 5 stages, versioning+compat, lifecycle state table, stable error taxonomy, traceability + invariant-ownership matrices, negative guarantees, conformance+change-control; reuses mcc_client models (NO parallel wire models)
│   ├── contract/conformance-manifest.json ← PR #43: deterministic machine-readable manifest for PR #44 (contract id/version, verdicts, authorization artifacts, error taxonomy, required invariants, validation entry points, golden-vector location); generated by mcc_client.contract.conformance_manifest(), drift-guarded by tests
│   ├── CANONICAL_GOVERNANCE_PROTOCOL.md ← PR #49: the official Canonical Governance Protocol + Canonical Ingress Pipeline. Reconciliation-with-PR#43 table (ONE wire contract, no drift), CanonicalProposal/GovernanceDecision lifecycles, 8 pipeline stages, adapter registry, version negotiation, unified observability, CI-enforced architecture guards, evidence, extension rules + adapter developer guide (quick-start). GovernanceDecision WRAPS (never replaces) mcc_client.Decision + Decision Token
│   ├── MULTI_CONTEXT_CONSENSUS.md ← N-of-M signed evaluator consensus: votes, policy, /consensus HTTP, deployment
│   ├── CONSENSUS_CHALLENGE.md ← gateway-issued one-time nonce: challenge handshake, single-use consume, binding/rejection table, MCC_REQUIRE_CHALLENGE
│   ├── unified-governance-runtime.md ← one runtime: architecture + state-machine + 3 sequence diagrams, path table, modified-payload→new-consensus invariant
│   ├── enforced-http-egress-proxy.md ← egress proxy: architecture/lifecycle/4 sequences, canonicalization+hash binding, SSRF, Docker network model + honest limits
│   ├── secure-https-egress.md ← HTTPS hardening: HTTPS-only mode, TLS verification, SSRF model, DNS-rebinding IP pinning, safe redirects, audit evidence
│   ├── credential-references-mtls.md ← governed credential refs + optional mTLS: provider interface, scope binding, resolution order, redaction, redirect credential behavior
│   ├── OBSERVABILITY.md       ← operational readiness: correlation model, error-code taxonomy, bounded metrics reference, liveness/readiness semantics, safe-logging rules, OTel config, alert install, incident response, evidence collection, preserved security invariants
│   ├── MIGRATION_NOTES.md     ← backward-compatibility + migration notes for the governance layers
│   ├── CI_MAINTENANCE.md      ← CI hygiene: GitHub Actions Node 20→24 migration, action version table, runner requirements, workflow least-privilege/persist-credentials, diagnosing deprecated-action warnings
│   ├── PILOT_VOLTAGENT_DEPLOYMENT.md ← deployable VoltAgent pilot: architecture, trust boundaries, config, scenarios, audit persistence, fail-closed, demo script
│   ├── PILOT_AXFLOW_CLINIC.md ← AXFlow Clinic Revenue Agent (PR #38): first productized BUSINESS pilot; PR#35→38 progression, clinic schema, four verdicts as clinic decisions, no-bypass, run/audit, NOT medical-advice/device/production-certified disclaimer
│   ├── PACKAGING_AND_SDK.md  ← PR #40: install (pip install mcc-core / editable), the stable `mcc` facade public API, quick start, back-compat with mcc_client, security invariants (readme of the mcc-core dist)
│   ├── ADAPTER_SDK.md        ← PR #50: the public Adapter SDK — purpose, trust boundary + CI architecture guards, adapter lifecycle, metadata/context/registration/validation/evidence, version compat, migration guide, packaging decision (curated engine-free wheel), explicit "SDK validation is NOT certification"
│   ├── security/              ← versioned, point-in-time security governance docs; published as-approved and never edited in place — status changes go in a separately dated addendum (docs-only handoff PR, post-PR#122-merge)
│   │   ├── MCC_CORE_STRATEGIC_ROADMAP_v1.2.md ← approved Strategic Engineering Roadmap v1.2 (28 Oct 2026): P0–P3 workstreams + acceptance gates, trusted-time assurance spec, failure-modes/recovery matrix, threat-model governance/PR traceability
│   │   ├── MCC_CORE_THREAT_MODEL_v1.0.md      ← STRIDE threat model v1.0 (28 Oct 2026): stable T-01…T-12 register, 6 trust boundaries, trusted-time/anti-NTP-spoofing spec, failure/recovery/attribution table, threat-to-PR traceability + PR description templates
│   │   ├── PR122_POST_MERGE_ADDENDUM.md       ← post-merge status update (29 Oct 2026) to the two docs above: PR #122 actually merged (`fdd7fe0`, final head `ee896c1`), Round 4–6 TrustedTime/dispatch-staleness/mandate-exp-clamp closure evidence, updated threat-to-control-to-test traceability; does not edit or re-date the originals
│   │   ├── PR124_P1_COMPLETION_ADDENDUM.md    ← post-merge status update (29 Oct 2026): P1 (Verifiable Delegation & Intent Binding, PR #124) merged at `9f1c8a7` (head `357dfdd`); scope-accurate STRIDE T-01/T-03/T-05/T-06/T-09 status table (do not generalize beyond the delegation path); P2-A/P2-B named next, not claimed complete; does not edit or re-date the originals
│   │   ├── STATUS_ADDENDUM_2027-01-01.md      ← status update (1 Jan 2027) for PRs #125–#182 at `main` `4cd7bdb`: per-threat T-01…T-12 status (Implemented (self-tested) / Partial / Unchanged — no independent review, so never CLOSED), each PR's own residual boundary, red-team corpus 175/0, P2 + fleet-plan F1–F7 status, suggested next order; does not edit or re-date the originals
│   │   └── README.md                          ← index; relationship to the pre-existing, differently-scoped docs/THREAT_MODEL.md, docs/SECURITY_MODEL.md, docs/ROADMAP.md
│   └── exhibits/              ← NIW exhibits (protected)
├── certifications/
│   └── manifest.json         ← PR #46 committed Certified Adapter Program manifest: only genuinely-CERTIFIED official adapters (reference + voltagent), each binding adapter id+version/contract/vector-set/status/covered-invariants/evidence_digest; deterministically ordered + schema-versioned; regenerated + verified in CI (verify-manifest) — hand-editing a status/digest fails CI
├── schemas/
│   ├── governance-capability-profile-v1.schema.json ← PR #47 published JSON Schema (draft-07) for the Governance Capability Profile; capability enums drift-guarded against the Python registry (test); the pure-Python validator is authoritative for cross-field invariants
│   └── adapter-certification-v1.schema.json ← PR #51 published JSON Schema (draft-07) for the deterministic certification.json (schema_version 1, certification_ingress adapter-sdk); the sdk_certification writer is authoritative
├── benchmarks/fleet_validation/ ← F7 harness: identity_pairs.py (layer A, fork pool), fleet.py (enforcement config with 3,000 signing agents + signed bundles; Fleet = redis-server + recorder + 3+1 gateway.app processes), http_layer.py (attack matrix + revocation + outage + rollback + stepped load with CPU/RSS/Redis ops), recorder.py (external service = ground truth), results/*.json; make fleet-validate-identity / fleet-validate-http
├── proof/
├── redteam/                 ← attack corpus, run in the required CI job `tests`: attacks/ (175 cases in 18 vectors, each asserts the secure property through the real stack in strict modes; test_controls.py proves honest calls execute), make_results.py --check (exactly 175 cases, none through), README.md (how to run, before/after, every changed expectation), 00_architecture.md + 01_results.md (original assessment of e600349, unchanged)
└── tests/
    ├── conftest.py
    ├── test_mcc_core.py       ← 42 tests: four verdict paths, replay, expiry,
    │                            fail-closed (Redis/OPA down), audit chain
    ├── test_authority.py      ← mandate-driven verdicts, constraint binding, expiry, deny-by-default
    ├── test_gateway.py        ← /evaluate + signed token through the gate, observe/inline, verify/export
    ├── test_egress_destination_policy.py ← the attacks that passed the removed MVP interceptor, against egress_proxy: other host, amount only in the query, GET/DELETE → DENY, nothing sent; an authorized action changed in host/port/path/query/method no longer matches its token; unlisted query parameter names → DENY for every identity (QUERY_NOT_ALLOWED), listed names allowed, list bound into the policy hash; the same for URL paths (incl. dot segments, encoding, case) and JSON body fields
    ├── test_nonce_store_diagnostics.py ← signed request during a real Redis kill → 503 AGENT_SIGNATURE_STORE_UNAVAILABLE (was 401 REPLAYED), replay still 401, nothing reaches the app; strict vs legacy consume contract; in-memory store: replay/expiry/reuse, expired entries dropped, no slowdown from 10k to 100k live entries
    ├── test_nonce.py          ← RedisNonceRegistry: atomic claim, cross-instance + concurrent replay, TTL bounds, fail-closed
    ├── test_gate_strict_verification.py ← gate refuses a caller that omits action/payload; nonce record outlives the token whatever the configured cap; enforce(now=) refused unless allow_caller_time (tests only, static guard)
    ├── test_idempotency.py    ← RESERVED/EXECUTED lifecycle, exactly-one winner, restart persistence, stale recovery, fail-closed
    ├── test_duplicate_execution.py ← one transaction_id = one dispatch under any idempotency key (after success, crash, concurrently; in-memory + modelled Redis); blocked-before-dispatch attempts do not use it up; after a restart with in-memory state past dispatches come back from the audit chain, a broken chain executes nothing
    ├── test_velocity.py       ← cumulative ceiling/anti-splitting, count + new-destination caps, concurrency safety, fail-closed
    ├── test_transaction_binding.py ← actor/resource/transaction + beneficiary/amount/currency substitution denied; non-payment compat
    ├── test_coordinator.py    ← a-h ordering, replay, shared idempotency key, audit-before-actuation, execution-failure recovery; test_velocity_release_matches_its_own_reservation_in_production_shape (regression for a pre-existing PR #122 coordinator defect found by this work: reserve()/release() each resolve their OWN fresh now when now=None (the universal production shape) and correlate by exact timestamp, so re-resolving a fresh now at release silently no-ops instead of carrying back the reservation's own now; fails toward over-conservative denial, never unauthorized execution; non-vacuity confirmed via a narrowly-scoped revert of only velocity.py+coordinator.py)
    ├── test_mandate.py        ← signed mandates: forged/expired/revoked/wrong-subject/scope-widening/backend-unavailable; MandateAuthority; actuation revocation
    ├── test_delegation.py     ← Verifiable Delegation & Intent Binding (37 tests, unit-level): non-vacuity baseline, forgery/tampering/malformed, scope escalation (action/resource/recipient/currency/amount/purpose incl. boundary-at-ceiling), transfer prevention + cross-tenant + policy-hash mismatch, expiry, revocation (revoked/no-registry/backend-unavailable), issuance-time fail-closed validation (parametrized over malformed fields), untrusted time source, atomic cumulative budget (split-transaction + per-delegation scope isolation)
    ├── test_delegation_governance_service.py ← Verifiable Delegation E2E through the real GovernanceService.execute_with_delegation (15 tests): baseline + unconfigured-delegation block, forgery, payload substitution (recipient/amount/currency derived from canonical payload only), cross-tenant, expired, replay, revocation race, backend failures (revocation + velocity), blocked-reservation-release-enables-legitimate-retry, concurrent cross-instance spending (real-Redis gated + in-memory companion) — asserts zero actuator invocations on every negative case
    ├── test_f6_owner_scope_budgets.py ← F6: several delegations of one owner / colluding recipients share one owner budget (baseline: 2x without it), wildcard vs exact owner entry, undefined budget refused, releases on owner refusal and pre-dispatch BLOCKED, concurrency in-process + two instances on real Redis; recipient binding (other agent / no agent / other tenant refused, zero upstream calls, same idempotency key then executes for the owner agent); strict config load; enforcement requires the config when delegation is enabled
    ├── test_delegation_builder.py ← build_governance_service wiring for the delegation owner trust root: MCC_DELEGATION_OWNER_TRUST_CONFIG unconfigured → delegation disabled; configured → DelegationVerifier built; disjoint from both the gateway's mandate/approval trust_set and the consensus evaluator trust config (even when both are configured simultaneously)
    ├── ha/                     ← P2-B High Availability & Safe Degradation fault-injection lab (real processes, real Redis; no src/ changes)
    │   ├── _redis_lab.py       ← RealRedisServer (genuine redis-server OS process: start/kill/restart on an ephemeral port); KillRedisOnFirstCall (proxy that really kills the real server as a side effect of its first call, then genuinely attempts the now-failing real call); ForgedClockRedisClient (the one deliberately-mocked primitive — forges only RedisTimeSource's TIME reply); build_coordinator/payment_token/killer_executor helpers
    │   ├── _crash_worker.py    ← real OS subprocess (python -m tests.ha._crash_worker) that SIGKILLs itself either right after a real idempotency.reserve() succeeds (--crash-point reserve) or inside the executor callback enforce() only invokes after durable dispatch-ownership commit (--crash-point dispatch)
    │   └── test_fault_matrix.py ← 12 tests, real-redis-gated: pre-dispatch crash+TTL-recovery, post-dispatch-ownership crash→never-double-dispatch→reconciliation→still-never-double-dispatch→fresh-op-still-works, audit-chain-integrity-after-recovery, real redis-server kill/restart (mid-operation fail-closed + full recovery), get_state fails-closed-not-not-found under real outage, cross-connection revocation-visibility race, cross-connection concurrent aggregate-spend ceiling, forged-clock fail-closed, audit-write-failure release+retry, iptables-DROP network-partition approximation (real rule, real bounded timeout, real cleanup+recovery-reverification) — every assertion counts actual actuator invocations, never just a status string
    ├── test_approvals.py      ← ESCALATE loop: full execution, single-use replay, denial terminal, substitution, policy drift, backend failure
    ├── test_enforcement_startup.py ← enforcement refuses development settings: published/placeholder/short/shared API keys, ephemeral signing + approver keys, observe mode, local fallback policy, process-local governance state, plain HTTP/loopback egress, the demo egress tenant, the local clock (MCC_TIME_TRUST_BACKEND), audit integrity switched off or a tampered/missing audit log (gateway, main.py, egress proxy); real fresh-process startup of gateway + main.py; error lists every problem and never a key value; per-request observe ignored in enforcement; both legacy isolation modes refused in every service that reads them, accepted in reference mode; reference mode unchanged
    ├── test_main_idempotency_binding.py ← main.py /evaluate idempotency cache: same key with a different amount/recipient/action/resource/type is DENY with no token and is audited; the original answer survives; identical retry still served from cache; concurrent different operations release one token; separator collision between principals
    ├── test_infra_profile.py  ← infrastructure profile: canonical payload, substitution denied, constraint convention, full E2E, core-stays-agnostic
    ├── test_robotics_profile.py ← robotics profile (2nd non-payment domain): zone/force constraints, restricted-zone DENY, full E2E, core-stays-agnostic
    ├── test_trust.py          ← multi-issuer trust set: resolution, rotation, disable/revoke/expiry, malformed config, pilot fail-closed startup
    ├── test_gateway_refusal_audit.py ← every gateway execution refusal made before the coordinator (scope, copied/expired/other-tenant mandate, constraint, profile, consensus) is one execution_refused record: ids, reason code and context hash, no raw values; identity refusals are not recorded; unwritable log never changes the refusal
    ├── test_mandate_bounds.py ← a mandate needs a named resource and policy version, its max_amount also bounds the total (released if blocked, kept if unknown; server cumulative limit replaces it), a payment needs a real currency/source/beneficiary
    ├── test_mandate_http.py   ← mandate HTTP: verify/execute/revoke, strict schemas, operator boundary, no-bypass (upstream unreached when blocked)
    ├── test_approval_http.py  ← approval HTTP: ESCALATE scenarios (approve/deny/single-use/substitution/policy-drift/expiry/concurrency/backend-down)
    ├── test_approval_request_limit.py ← approval requests per agent and window: gateway HTTP + egress proxy; 429 and no record at the limit, also concurrently; other agents/tenants and existing approvals unaffected; one audit record per window; registry down → 503; env parsing, enforcement refuses 0
    ├── test_approval_operator_review.py ← operator review of approvals (40 tests, gateway HTTP routes + one egress-proxy case): GET /approvals/{id}/review shows payload/constraints/expiry to the operator key only; review_digest covers every authority-bearing field, wrong digest always 409, missing digest 409 when review is required (request stays PENDING); requested TTL above the ceiling → 422; omitted policy_hash bound to the current policy; approve/deny/invalidate recorded as approval_decision without raw payload; unwritable audit blocks approve, not deny; enforcement-mode config fails closed
    ├── test_r1_approval_mandate_binding_http.py ← R1 remediation (79 tests, real HTTP routes + one real-socket + real-Redis cross-instance): approval-minted mandate bound to the exact approved operation on EVERY route (/mandates/execute AND /approvals/{id}/execute) -- the four original red-team R1 cases (V05 + V16 x3), post-approval amount/recipient/currency/source/extra-field/action/transaction/actor/resource changes, tampered/untrusted/partially-bound approval evidence, expired/revoked/invalidated, cross-route single-use, concurrent single winner (in-memory + 3 Redis-backed gateways), coordinator fail-closed without an ApprovalService, legitimate execution + standing-mandate back-compat
    ├── test_r2_numeric_constraint_http.py ← R2 remediation (196 tests): NaN/±inf/negative values (incl. "nan"/"inf"/"-1e9" strings, raw NaN/Infinity JSON literals), booleans, unparseable/non-scalar amounts and (main.py) a missing amount rejected cleanly (no HTTP 500) on /mandates/execute, /approvals/{id}/execute, /consensus/execute, egress /v1/http/execute (audit proves no pre_actuation), gateway/app.py + main.py /evaluate (no token), and delegation (service-level: no HTTP route); zero actuator calls for invalid input, exactly one for valid; valid boundaries (0, exact cap, finite over-cap CONSTRAIN, explicit negative min_, parseable numeric strings) preserved; main.py OPA path vs a worst-case allow-all stub OPA (invalid input never reaches OPA, no token; unserializable args → DENY not 500) + main.py governance mode (full 3-of-3 quorum over invalid payload → no token, coordinator never reached) + static guard that policies/mcc.rego payment rules require is_number(amount) (ALLOW also amount >= 0)
    ├── test_r3_constraint_validation_http.py ← R3 remediation (179 tests): unsupported/misspelled/wrong-case/malformed constraint keys (the 6 original V08 cases + mixed, operators, nested paths, wrong-typed bounds, unsatisfiable, non-object) never authorize: /mandates/execute + /mandates/verify (MALFORMED_MANDATE_CONSTRAINTS), /approvals (422; legacy record not approvable; legacy approval-minted mandate blocked on both routes), consensus (strict schema, no constraint surface), egress (invalid policy → DENY, no pre_actuation), gateway/app.py /evaluate (no token; invalid PILOT_POLICY refuses to load), AuthorityModel ESCALATE→DENY, delegation (service-level: constraints claim refused/blocked); zero actuator calls for invalid, exactly one for valid; documented forms (egress body.amount, dotted/hyphen fields, empty allow-list, negative min/max range) preserved
    ├── test_r3_oversized_numeric_http.py ← R3 follow-up (98 tests): ints beyond the double range (±10**400, 2**1024; 10**5000 for message bounding) are a controlled rejection, never OverflowError/HTTP 500: constraint_errors total (max_/min_/allowed_), MandateRegistry refuses, AuthorityModel DENY, POST /approvals 422 + no record, signed + approval-minted mandates MALFORMED_MANDATE_CONSTRAINTS on both routes (0 actuator calls), oversized VALUES (payment amount / generic / robotics force / infra replicas) PROFILE_ERROR or violation (never clamped) on mandate/approval/consensus/egress/gateway-app/main fallback+OPA+governance/delegation; valid controls (10**300, int(sys.float_info.max)) execute exactly once
    ├── test_r4_action_url_binding_http.py ← R4 remediation (487 tests): action names cannot alter upstream URLs -- the 4 original V02 cases (dotdot/query/fragment/newline) + encoded/double-encoded traversal & separators, slash/backslash, query/fragment/matrix, CR/LF/controls/whitespace, non-ASCII look-alikes, absolute/scheme-relative/userinfo/port, dot segments, empty/overlong; every route (/mandates/execute incl. the original pay_* scope, POST /approvals 422 + no record, legacy approval mandate on both execute routes, /consensus/execute with full quorum, delegation service) BLOCKED INVALID_ACTION_NAME with ZERO actuator calls and ZERO requests on a raw-socket receiver; rejected attempt reserves nothing (same idempotency key then executes) and writes no pre_actuation; the 3 URL sinks refuse before any connection; valid actions (incl. dotted/hyphen) execute exactly once with wire line exactly POST /<action>; real uvicorn notification service receives nothing for unsafe names
    ├── test_v05_mandate_tenant_binding_http.py ← V05 remediation (59 tests, real HTTP routes + real per-mount auth): strict signed tenant_id on mandates -- matching tenant executes exactly once; cross-tenant with the same trusted issuer, missing/empty/blank/padded/case/newline/null/non-string/mismatched tenant_id BLOCKED (MANDATE_TENANT_*) with zero actuator calls, no pre_actuation and no idempotency reservation; tampering (rewrite/add/remove) breaks the signature; request body / other tenant's key cannot supply the tenant (422 / 401); tenant binding never overrides subject/action/resource/constraints; approval-minted mandates carry the tenant and are enforced on BOTH routes, incl. shared approval store + approver key (reproduced cross-tenant burn now blocked; approval stays usable by its own tenant); consume() refuses another tenant without consuming; explicit legacy-unscoped mode documented (no isolation for claimless, present claim still enforced); strict default for library + builder, unknown mode refuses; delegation cross-tenant blocked
    ├── test_v05_agent_identity_http.py ← V05 part 2 (real HTTP auth, two agent credentials in ONE tenant): A executes its own mandate once; B with A's copied mandate (actor=A → AGENT_PRINCIPAL_MISMATCH, actor=B → SUBJECT_MISMATCH) blocked with zero tokens/actuator calls/reservations/pre_actuation, then a legitimate retry with the same idempotency key executes; missing/unknown/revoked/shared/other-tenant/empty keys + header/body identity spoofing blocked on all 3 identity routes; cross-tenant; approval creation for another agent refused (no record) and both approval execute routes enforce identity without consuming the approval; single-use preserved; payload/transaction/action substitution; library: omitted/untrusted agent refused; legacy mode; registry/config fail-closed; builder wiring
    ├── _agent_credentials.py  ← V05 part 2 test helper: per-agent registry builders, shared_tenant_key(), derived_agent_key(), trusted agent() for direct library callers
    ├── test_f1_consensus_identity_http.py ← F1 (real HTTP + real evaluator quorum): B with its own key as A on /evaluate, /consensus/challenge|verify|execute and the quorum /vote → refused (403/BLOCKED), zero receipts, challenge not consumed, no audit record; A's challenge/votes unusable by B (as A or as B); votes for another/no tenant not counted; shared/revoked/other-tenant/unknown keys, spoofed headers, identity body fields (422); shared key may evaluate only non-agent identities; library strict mode; challenge/verifier/evaluate-identity units; positive controls (A and B own ops, A after B's rejected attempt with the same idempotency key, single-use preserved)
    ├── test_f1b_runtime_identity_http.py ← F1b (real HTTP): gateway /evaluate shared key refused for every identity (+ same idempotency key usable after rejection), egress proxy (service/revoked/other-tenant/unknown keys, actor≠principal, spoofed headers/body, copied approval, no audit record, retry with same key), main.py (shared key, foreign session, per-actor idempotency cache), Pilot Execution API (actor≠principal, copied operation id → NOT_FOUND, cross-tenant, spoofed headers, retry), units; zero side effects on every negative, positive control on every surface
    ├── test_runtime_tenant_bound_consensus.py ← egress proxy + main.py consensus tenant-bound: two deployments for different tenants on one real Redis + one evaluator pool cannot use each other's challenge/votes (zero upstream calls / no token) and the refused attempt does not spend the owner's challenge; untenanted/other-tenant votes refused; each boundary alone; egress non-vacuity (both unbound → executes)
    ├── test_f1_coordinator_tenant_binding.py ← F1 defense in depth (6): a tenant-bound EnforcementCoordinator (forced on by every GovernanceService) refuses votes for another/no tenant and challenges issued to another tenant/principal, with genuinely signed tokens and no service in front; an unscoped coordinator never consumes a tenant-scoped challenge; positive controls
    ├── test_agent_signature.py ← signed agent requests: altered, replayed, expired, foreign and malformed signatures, registry and startup rules (middleware directly); the same through real HTTP on all five services with the SDK signer
    ├── test_operator_signature.py ← signing operators: altered/replayed/foreign/agent signatures, registry and startup rules, revocation, real gateway + egress routes, audit names the operator
    ├── test_compose_identities.py ← static check over all pilot composes: signatures only, no shared operator key, own audience per service, each private key in one container, enough separate evaluators for the threshold
    ├── test_governed_client_no_demo_identity.py ← enforcement mode: GovernedMCCClient refuses the demo policy_hash/audience/tenant_id, omitted or given, each named; own identity constructs; reference mode keeps the demo defaults; egress enforcement_problems names MCC_EGRESS_TENANT_ID = demo tenant
    ├── test_governed_client_explicit_authority.py ← GovernedMCCClient without an explicit authority (omitted or None) refuses to construct, also via the examples/ shim; explicit default_demo_authority() still works; egress proxy + mcc_agent pass their own builders
    ├── test_services_do_not_import_examples.py ← CI guard (AST, never imports): no module under gateway/, egress_proxy/, src/, pilot*/, clinic_service/, server/, mcc/, sdk/python/src or main.py imports from examples/ (import, from-import, in-function, importlib.import_module/__import__ strings); EXEMPT with reasons: mcc_agent/demo.py + the mcc_compliance certification harness; a stale exemption fails
    ├── test_service_coordinator_wiring.py ← CI guard: the service modules that build an EnforcementCoordinator are pinned (a new one fails until added); each service is built the way it runs and its coordinator must have the integrity monitor, tenant-bound consensus and the auth middleware's revocation list, or an EXEMPT entry with a reason (gateway, egress proxy, main.py, Pilot Execution API); non-vacuity per protection
    ├── test_credential_recheck_at_dispatch.py ← F2: a credential revoked after the decision (during the idempotency reservation) dispatches nothing on the gateway, the egress proxy and the Pilot Execution API (token carries credential_id; coordinator asks the same list before dispatch ownership); unreadable list at dispatch → BLOCKED; released, so the rotated credential executes the same idempotency key once; non-vacuity without the check
    ├── test_trusted_time_services.py ← T-04: the Redis clock keeps working in a later event loop (non-vacuity: one shared client fails "Event loop is closed"), rollback check survives the loop change; enforcement refuses local; egress proxy: one Redis clock in client/gate/approvals/coordinator/executor, executes with it, executes nothing when Redis is gone or its clock is an hour off; main.py (fresh process): one clock in gate/challenge/coordinator; GovernedMCCClient issues tokens at the trusted time and executes nothing when its clock cannot vouch
    ├── test_registry_lookup_scaling.py ← the four per-request registry checks do not slow down from 2k to 200k identities (non-vacuity: 5/5 fail on the old scans); deterministic no-full-scan guard; answers unchanged (tenant/revoked/unknown/missing/multi-tenant); a refused version leaves no object, indexes read-only and consistent, a new version inherits nothing; gc.freeze only for large registries loaded from file
    ├── test_registry_bundle.py ← F2: plain registry edits (un-revoke) load in reference mode (baseline) and are refused in enforcement; valid agents/operators bundles load unchanged; any change after signing, another key, kind swap, malformed/invalid fields refused; rollback refused, same version reloads, refused bundle does not move the mark, marks per kind+key, store failure refuses; real Redis: rollback seen by another service, 200 concurrent advances keep the max, Redis down refuses; main.py + egress proxy fresh-process start only with a valid current bundle; signing script round trip
    ├── test_agent_revocation.py ← revoking an agent credential on running services: operator route, script, unreadable list, and two gateways + egress proxy under traffic with a real Redis
    ├── test_agent_provisioning.py ← V05 part 2 (19 tests): per-principal credential placement (0400, own dir only), hash-only registry resolving each key to its own principal, reuse/rotate-one, fail-closed ambiguity, CLI never prints keys, agent-side loader fail-closed + refuses a provisioning map; signing agents: key pairs, reuse/rotation, no way back to bearer
    ├── container/test_agent_credential_isolation.py ← V05 part 2 REAL-CONTAINER test (18) on docker-compose.pilot-voltagent.yml, mandatory CI job agent-credential-isolation: B's env/files/mounts/images expose no A credential, provisioning map, shared/operator key or build-context canary; B with its own key + A's copied mandate refused on both execute routes + POST /approvals; spoofed headers/body nothing; no audit record/receipt/approval consumption; positive controls (A executes with B's attempted idempotency key, single-use, B executes its own, audit verifies). Runs only with MCC_RUN_CONTAINER_TESTS=1; MCC_REQUIRE_CONTAINER_TESTS=1 makes missing Docker a failure
    ├── test_consensus.py      ← N-of-M consensus: unanimity/threshold/veto, forged/duplicate/mismatched/expired votes + resource/policy_hash/nonce binding fail-closed
    ├── test_consensus_http.py ← consensus HTTP: verify + execute, below-threshold/veto/forged → BLOCKED (upstream unreached)
    ├── test_consensus_enforcement.py ← mandatory consensus at the coordinator: valid 3-of-3 actuates; every invalid/incomplete case BLOCKED before executor runs
    ├── test_consensus_enforcement_http.py ← mandatory consensus E2E HTTP: valid 3-of-3 reaches downstream; missing/<3/veto/duplicate/untrusted/bad-sig/expired/mismatch/replay denied + upstream unreached; cross-path (mandate execute) also fails closed
    ├── test_consensus_builder.py ← build_governance_service wiring: MCC_REQUIRE_CONSENSUS without trust config refuses startup (no fail-open); with config enables the coordinator gate; challenge service always built + MCC_REQUIRE_CHALLENGE
    ├── test_challenge.py      ← consensus challenge service/registry: strong unique nonce, single-use consume, unknown/expired/reused/mismatch fail-closed, concurrency single-winner
    ├── test_challenge_coordinator.py ← coordinator consumes the challenge once before actuation; challenge_consumed before pre_actuation; unknown/expired/nonce/actor/resource mismatch BLOCKED
    ├── test_challenge_http.py ← challenge E2E HTTP: gateway-issued nonce; valid flow reaches downstream once; reused/expired/unknown + every binding mismatch denied; client-supplied nonce w/o challenge denied
    ├── test_challenge_redis.py ← multi-instance challenge: cross-instance visibility + single-use consume (no double-spend), TTL expiry, backend-down fail-closed
    ├── test_pilot_client.py   ← pilot HTTP SDK: four verdicts, /ready, audit verify, approvals, consensus challenge/verify/execute; no direct-execute method
    ├── test_pilot_startup.py  ← pilot fail-closed startup (no trust / no verifier refused) + /ready Redis-required helpers
    ├── test_pilot_driver.py   ← runbook driver: consensus execute over the SDK reaches upstream; votes bind to nonce + policy hash
    ├── examples/test_pilot_reference_integration.py ← outbound-HTTP reference: four paths + re-consensus + no-bypass + Redis fail-closed
    ├── _egress_harness.py     ← egress test harness: live upstream + evaluator pool + build_app driver
    ├── _tls_harness.py        ← deterministic local CA + cert minter + HTTPS server runner (offline TLS tests)
    ├── test_egress_canonical.py ← canonicalization/hash binding: equivalence-stable, tamper-sensitive, clamp re-canonicalizes; rebuilt URL carries exactly the signed query (encoded &, =, #, +, %, CR/LF)
    ├── test_egress_decision_audit.py ← every egress decision that executes nothing (DENY, ESCALATE, CONSTRAIN awaiting consensus, SSRF/malformed refusal) is one audit record without raw path/query/header/body values; unwritable log: DENY stays DENY, ESCALATE opens no approval; executed and coordinator-refused requests are not double-recorded
    ├── test_egress_refusal_limit.py ← per-principal refusal limit (429): probes stop at the limit, also concurrently; other principals, executions, ESCALATE and upstream failures unaffected; one audit record per window; registry down → 503; approval not consumed
    ├── test_executor_authorization.py ← both HTTP executors refuse unsigned, forged, changed, expired, foreign, reused and wrong-operation tokens with nothing sent; no trusted keys = refuse; keys bindable once; the real proxy still executes
    ├── _egress_auth.py        ← real signed tokens for tests that call an executor directly
    ├── test_egress_ssrf.py    ← SSRF: loopback/private/link-local/multicast/IPv6/CGNAT/metadata/rebinding/creds/scheme/port fail-closed
    ├── test_egress_https.py   ← HTTPS: valid TLS executes; expired/self-signed/untrusted/wrong-host rejected; HTTP rejected; peer-IP pin; mixed DNS
    ├── test_egress_redirects.py ← redirects: downgrade/private/creds/loop/max rejected; cross-origin sensitive-header stripping
    ├── examples/test_enforced_egress.py ← E2E egress: ALLOW/DENY/ESCALATE+approval/CONSTRAIN-re-consensus, replay, tamper, no-bypass, Redis fail-closed
    ├── examples/test_egress_governance_audit.py ← audit-before-execution, extended-but-verifiable chain, payload-hash binding
    ├── _tls_harness.py        ← (extended) local CA/cert minter + HTTPS + stdlib mTLS servers
    ├── test_egress_credentials.py ← credential scope binding, resolution, header injection, redaction, cross-origin stripping
    ├── test_egress_mtls.py    ← optional mTLS via refs: valid; missing/mismatched cert+key; invalid CA; server-trust/SSRF still enforced; temp cleanup
    ├── test_egress_observability.py ← correlation generate/validate/reject, redaction, bounded metric labels, telemetry-failure isolation, liveness≠readiness, correlation→header/audit, secret never in metrics/logs/response/ready/audit, audit-before-execution
    ├── test_demo_server.py    ← demo-server lifecycle: shutdown requested + thread joined + none survive, cleanup on exception, startup-failure reported, shutdown-timeout fails explicitly, no thread leak, success→exit 0, failure→non-zero
    ├── test_smoke_ports.py    ← PR #39 port-race guard: free_port() returns distinct bindable ports; the 4 smoke demos use free_port and hardcode no fixed listen port (regression guard for the smoke_stress flake)
    ├── test_runtime_audit_integrity.py ← main.py and egress proxy run the audit-integrity monitor: after a same-length rewrite of a middle record (head intact) egress sends nothing (503) and main.py issues no token (not even a cached one), each boundary tested alone + non-vacuity with both removed; approved ESCALATE not executed; three services on one real Redis each HEALTHY on their own key (a shared key blocks all three)
    ├── test_client_tls_reuse.py ← the root bundle is parsed once per process (gateway upstream, egress, concurrent first use); untrusted certificate / wrong host still refused after a good handshake on the shared context; replaced roots apply on the next request; unreadable roots refuse; a governed CA or client identity never shares a context, an empty client certificate is refused
    ├── test_f7_fleet_validation.py ← F7 CI-sized: layer A over 120 principals (0 accepted, every principal accepted as itself) + non-vacuity with the checks disabled; layer B (redis-server required) on real gateway processes: attack rows actuate nothing at the recorder, owners still execute, one record per raced challenge, 3 of 12 payments under the shared count, revocation stops every replica, older registry refused at restart, Redis loss → 503 and nothing executed; planted-marker control
    ├── test_audit_head.py ← truncation, rewrite and deletion of the audit log are detected: by <log>.head next to it (verify_chain, append) and by the head of the last HEALTHY pass in the integrity registry (memory + modelled Redis); crash lag, legacy logs, copies and the uncovered window are pinned too
    ├── test_audit_tail_read.py ← P2-A2 differential equivalence (27 tests): a test-only reference forward-scan vs. the optimized backward-seek _tail_last_nonblank_line(), over empty/blank-only/single-entry/many-trailing-blank/non-ASCII-UTF-8/chunk-boundary-straddling/corrupted-last-line/large-file/200-trial-fuzz cases; a bytes-read-instrumented proof the read is genuinely O(tail) on a ~2MB file; pins the one disclosed scope difference (historical non-last-line corruption no longer incidentally detected, still caught by verify_chain())
    ├── test_audit_optimization_regression.py ← P2-A2 adversarial regression (10 tests, real OS processes/real SIGKILL via tests/_audit_fault_worker.py, not in-process simulation): concurrent real-process appends never corrupt the chain, concurrent reads during concurrent writes stay consistent, crash-before-fsync recovery, crash-while-holding-lock auto-releases, corrupted-last-line fails closed (not a silent chain restart), verify_chain() still detects tampering anywhere, simulated ENOSPC rolls back to the exact pre-attempt size, lock-timeout behavior unchanged, stale in-memory prev_hash never used for a real write, governed-stack actuator-call counts unaffected
    ├── test_audit_integrity.py ← P2-A3 (36 tests): state machine (UNVERIFIED/VERIFYING/HEALTHY/UNHEALTHY), explicit ONE-TIME trusted-bootstrap policy (missing/empty file), freshness/staleness (stale HEALTHY -> UNHEALTHY; untrusted-clock fail-closed), trusted recovery (explicit new pass required, never silent), InMemory + modelled-Redis registry CAS semantics (stale-generation rejected, malformed record, backend-down -> IntegrityBackendUnavailable), multi-worker visibility across a shared modelled Redis, append()-never-triggers-a-full-scan guard (PR #128 O(tail) invariant preserved), periodic verification runs on a worker thread (never blocks the event loop), real concurrent append() vs verify_once() under genuine thread+lock contention. Hardening round: bootstrap latch survives a simulated process restart (durable registry latch, not just prev_hash) + is one-way (no clearing method) + non-vacuity; AuditLog.genesis_fingerprint_safe() stability/distinctness/None-for-empty; Redis bootstrap-latch atomicity + backend-down; a routine in-flight pass no longer blocks current_state() when a prior HEALTHY result is fresh (replaces the old VERIFYING-blocks-gating test) + non-vacuity reproducing the pre-fix local-flag short-circuit
    ├── test_audit_integrity_enforcement.py ← P2-A3 (34 tests): both enforcement boundaries end-to-end through the REAL GovernanceService/EnforcementCoordinator -- issuance (execute_with_mandate, execute_with_consensus, the shared _integrity_gate directly) and dispatch (direct EnforcementCoordinator.enforce() call, proving the "direct API bypass" is still blocked); every BLOCKED case asserts zero actuator/issue_token calls; non-vacuity companions (integrity_monitor=None, the pre-P2-A3 baseline) proving the identical scenario would otherwise execute; restart-with-corrupted-file-blocks-before-any-execution; healthy-ALLOW-executes-exactly-once + idempotency/UNKNOWN semantics unaffected; backward-compatibility spot-checks (default integrity_monitor is None). Hardening round: journal deletion/truncation AFTER initialization blocks BOTH boundaries with zero actuator calls (delete + truncate-to-zero, even with allow_empty_bootstrap=True) + non-vacuity reproducing the pre-fix reusable-bootstrap logic; a worker whose own audit log differs from another worker's does not inherit the other's shared-registry HEALTHY (cross-worker identity mismatch) + non-vacuity reproducing the pre-fix no-identity-check current_state(). Second hardening round: deterministic cloned-genesis-collision reproduction (proves the pre-fix bug against real verify_chain()+set_if_newer, before any fix) + the fix (write-path physical-identity veto, both enforcement boundaries, zero actuator calls on either worker) + its own non-vacuity companion + explicit-out-of-band-recovery test. Third hardening round: non-vacuity proving the "A-first" residual gap was real (pre-this-round, the worker whose write established the identity stayed HEALTHY); the fix, parametrized over BOTH race orderings, proving every worker -- not only the one vetoed -- is blocked through both enforcement boundaries with zero actuator calls; the global latch is never cleared by a later HEALTHY pass/higher generation/simulated process restart; test_worker_with_different_audit_log_does_not_inherit_shared_healthy's own prior assertion (the "winning" worker stays HEALTHY) deliberately updated, not weakened, to match the new correct behavior
    ├── test_audit_integrity_redis_event_loop.py ← P2-A3 hardening round, Finding 2 (4 tests, REAL redis-server, not mocked): reproduces the raw cross-event-loop RuntimeError("Event loop is closed") when a Redis-backed registry's client first used inside build_governance_service()'s throwaway startup asyncio.run() is reused from a later, different event loop; proves the fixed pattern (reset_connections_for_new_event_loop() called inside the SAME throwaway loop before it tears down) survives multiple periodic-verification cycles + repeated current_state() calls on a separate, later event loop; confirms the pre-fix failure mode resolves to a clean fail-closed UNHEALTHY (never a crash/hang/false-HEALTHY) even without the fix, and that a real redis-server kill mid-workload on the FIXED pattern also resolves cleanly to UNHEALTHY
    ├── test_audit_integrity_identity_collision_redis.py ← P2-A3 second + third hardening rounds (6 tests, REAL redis-server, not mocked): two physically distinct audit files sharing a cloned genesis record, over the REAL Lua CAS script -- sequential (B-then-A) and genuinely concurrent (asyncio.gather) orderings proving the write-path identity veto holds under real network round-trips, not just the in-memory faithful double; the OTHER race ordering (A-then-B) + 5 repeated concurrent runs proving the GLOBAL conflict latch blocks BOTH workers regardless of which one's write establishes the identity first; a healthy-shared-file regression (two workers genuinely sharing one physical file) confirming the veto/latch never spuriously fires against itself
    ├── _audit_fault_worker.py ← P2-A2 real-subprocess worker for the adversarial regression suite above: modes append / hold-lock / crash-before-fsync (SIGKILLs itself at the real os.fsync() call)
    ├── test_mcc_agent.py      ← governed agent E2E: ALLOW/DENY/ESCALATE(+invalid approvals)/CONSTRAIN, replay/nonce/idempotency, Redis fail-closed, SSRF/malformed, audit-before-exec, bypass, real external execution, state-unchanged-after-blocked
    ├── test_mcc_agent_no_direct_egress.py ← static guard: no forbidden networking imports in src/mcc_agent (incl. subprocess); no direct-execute surface
    ├── test_pilot_release.py  ← Pilot v0.1 release matrix: version metadata, clean/fail-closed startup, four verdicts, audit-evidence completeness, audit-before-exec, chain verify, no-exec-before-auth, constrained-payload-executed, Redis replay (gated)
    ├── test_governed_executor_pilot.py ← Real Governed Executor Pilot E2E: ALLOW->genuine EXECUTED (confirmed receipt), DENY/ESCALATE(approve)/CONSTRAIN, replay, altered payload, expired, missing-auth, invalid approval, Redis outage, audit-write-failure, mismatched receipt != EXECUTED, no direct bypass (real gateway + gate + audit + receipt)
    ├── test_reference_governed_agent.py ← Reference Governed Agent (20 tests): four verdict flows→genuine EXECUTED, forged/expired/mismatched approval fail-closed, ESCALATE preserves original payload, CONSTRAIN executes only clamped payload, altered-votes rejected, receipt-verification fail-closed, Redis outage, audit verify, no-direct-execution static guard, provider invariants
    ├── test_integration_contract.py ← PR #43 integration-contract scenario gaps (9 tests) through the REAL gateway via mcc_client: invalid signature / expired authorization / replay / invalid policy hash / gateway-unavailable all fail-closed (no execution, tool never called), audit-evidence generation→offline verify (PR #42 bundle VERIFIED + tamper→INVALID), DENY no fabricated receipt, framework-neutral public API guard
    ├── test_integration_contract_layer.py ← PR #43 normative-layer reconcile (46 tests, offline): version compat vectors + fail-closed, error-taxonomy vectors + full MCCError mapping + fail-closed-to-INTERNAL, decision golden vectors through the EXISTING Decision.from_response, conformance-manifest determinism + no-drift + self-consistency, backward-compat (frozen top-level exports + facade parity), reconcile guards (no parallel models, no I/O, framework-neutral, spec pins normative statement)
    ├── contract_vectors/       ← PR #43 framework-neutral golden vectors (decisions/versions/errors JSON) — offline, checkout-independent; replayable by an external adapter author and by PR #44
    ├── test_compliance_suite.py ← PR #44 compliance & certification (35 tests, offline): strict manifest validation (dup-id/unknown-type/version-mismatch/no-fallback), reference + VoltAgent CERTIFIED through the SAME boundary, 8 deliberately non-compliant doubles rejected (always-allow fabrication, bypass, malformed, exception, mandatory-skip, unknown-verdict, wrong-version, missing-audit), deterministic + timestamp-independent fingerprint (changes with adapter/vectors/contract version), report cleanliness (no secrets/paths), CLI exit codes 0/1/2, framework-neutral vectors
    ├── test_certified_adapter_program.py ← PR #46 Certified Adapter Program (22 tests, offline): reference + VoltAgent CERTIFIED; non-conforming NOT_CERTIFIED + never in manifest; version binding (unsupported→fail-closed); determinism + dict/scenario-order independence; tamper/stale detection (edited digest/counts/forged CERTIFIED entry rejected; changed adapter-version/scenario/contract/vector-set changes digest); boundary integrity (framework-neutral, self-attestation ignored, no network/signing/gate/execution)
    ├── test_sdk_certification.py ← PR #51 Adapter-SDK certification (9 tests): SdkReferenceAdapter CERTIFIED through the SDK ingress (18/18 vectors via the ONE existing engine); all outputs deterministic (certification.json/evidence.json/certification-report.md byte-identical across runs; no wall-clock); certification.json conforms to the versioned schema; non-conforming SDK adapter→NOT_CERTIFIED; SDK-exclusive ingress guard (bridge imports mcc_adapter_sdk, never gate/authority/consensus/signing); certify_sdk_adapter is the stable public API; existing ComplianceAdapter path still certifies (backward-compat)
    ├── test_capability_profile.py ← PR #47 Governance Capability Profile (32 tests, offline): baseline == contract invariants; schema-enum↔registry drift guard; valid/minimal/full/unsupported/voltagent fixtures; each invalid fixture→its stable code (overlap/unknown/version/false-cert/constraint); missing-baseline/duplicate/unknown-field/identity fail-closed; canonicalization order-independence + digest determinism; certification linkage trust-ladder (self_declared=false, identity-mismatch→REJECTED); CLI 0/1/2 + no stack trace
    ├── capability_profiles/    ← PR #47 framework-neutral profile fixtures (4 valid incl. non-normative voltagent example + 4 invalid), offline; drive the validator + CLI tests
    ├── interoperability/       ← PR #48 Multi-Adapter Interoperability Proof (48a foundation): ONE shared out-of-process MCC Gateway (real HTTP), a framework-neutral AdapterProof boundary, the 7 common governance scenarios (ALLOW/DENY/REPLAY/MISMATCH/AUDIT/GATEWAY_UNAVAILABLE/INVALID_OR_EXPIRED), a deterministic evidence bundle, and AST bypass guards. 48a ships adapter 5/5 (Generic HTTP over real httpx→bound gateway); real framework adapters LangGraph (48b), AutoGen (48c), CrewAI (48d), VoltAgent (48e) all landed — matrix COMPLETE (5 adapters × 7 scenarios; 4 real ecosystems + neutral HTTP). Frameworks pin mutually-incompatible deps (crewai pydantic<2.13 vs autogen pydantic>=2.13) so each is proven in its OWN isolated CI job over the identical shared path; the 5/5 matrix is the union of jobs
    │   ├── _gateway_process.py ← the ONE shared Gateway booted as a real subprocess (env-configured: consensus trust + require-consensus/challenge + isolated audit + receipt-verifying notify upstream); reuses gateway.app + build_governance_service (no parallel governance)
    │   ├── harness.py          ← SharedGovernedGateway (spawns+health-gates the subprocess; plays evaluators for consensus votes) + AdapterProof protocol + run_common_scenarios (7 scenarios via real mcc_client over HTTP)
    │   ├── evidence.py         ← deterministic multi_adapter_matrix builder + capability→evidence map + fail-closed structural validation (missing scenario/provenance/audit/unproven-capability → FAIL)
    │   ├── adapters/generic_http.py ← FRAMEWORK-NEUTRAL HTTP INTEGRATION (canonical proposal, real transport boundary; no framework)
    │   ├── adapters/langgraph_adapter.py ← PR #48b REAL FRAMEWORK INTEGRATION (2/5): builds+invokes a native langgraph.graph.StateGraph→CompiledStateGraph offline, extracts the node's proposal, normalizes to canonical. Isolated optional dep (requirements-langgraph.txt); registered only if langgraph importable; dedicated interop-langgraph CI job installs it + fails if absent/not-exercised
    │   ├── adapters/autogen_adapter.py ← PR #48c REAL FRAMEWORK INTEGRATION (3/5): runs a native autogen_core.RoutedAgent on a SingleThreadedAgentRuntime offline (Microsoft AutoGen v0.4+, autogen-agentchat/core 0.7.5), the message-handler emits the proposal, normalizes to canonical. Isolated optional dep (requirements-autogen.txt); registered only if autogen_core importable; dedicated interop-autogen CI job installs it + fails if absent/not-exercised
    │   ├── adapters/crewai_adapter.py ← PR #48d REAL FRAMEWORK INTEGRATION (4/5): builds+runs a native crewai.flow.flow.Flow (@start/@listen steps) via the framework's own kickoff entrypoint offline (crewai 1.15.5), the final step emits the proposal, normalizes to canonical. Opts out of CrewAI telemetry/tracing/OTel BEFORE importing crewai (native run stays offline). Isolated optional dep (requirements-crewai.txt); registered only if crewai importable; dedicated interop-crewai CI job installs it + fails if absent/not-exercised
    │   ├── adapters/voltagent_adapter.py ← PR #48e REAL FRAMEWORK INTEGRATION (5/5 — completes the matrix): VoltAgent is Node/TS, so exercised across a language boundary — runs the real @voltagent/core Agent (2.8.1) in a Node subprocess (integrations/voltagent/src/interop-originate.ts, deterministic offline model; native agent selects its governed tool, subprocess emits the proposal as JSON), normalizes to canonical. Registered only if node + @voltagent/core + tsx present (else ImportError→skip); dedicated Node-based interop-voltagent CI job (setup-node + npm ci) installs it + fails if absent/not-exercised. Uses subprocess (NOT a governance bypass — the Node side only originates the proposal, never executes)
    │   ├── schemas/multi_adapter_matrix.schema.json ← committed JSON Schema for the evidence matrix
    │   ├── test_matrix.py / test_shared_governance_path.py ← 14 tests: 7/7 scenarios, one shared gateway+policy-hash, real-HTTP boundary, capability-evidence, audit verify, evidence hygiene (no secrets/paths) + AST guards (adapters can't import governance internals / mint decisions / execute locally)
    │   └── test_canonical_ingress.py ← PR #49 evidence: every registered PR#48 adapter → mcc_protocol.CanonicalProposal → the ONE CanonicalIngressPipeline → the real shared gateway (over HTTP) → GovernanceDecision (wrapping the authoritative Decision+token); asserts all traverse the IDENTICAL 8-stage pipeline + one protocol version; writes artifacts/protocol/canonical_ingress_evidence.json (secret-free)
    ├── adapter_sdk/            ← PR #50 Adapter SDK tests (offline + one gateway-backed): metadata (immutable/deterministic/version+capability fail-closed), adapter interface (translation, no authoritative verbs, abstract enforcement), AdapterContext (bounded/unserializable-rejected/no-secrets-in-repr), AdapterRunner (mandatory 8-stage pipeline, no bypass, fail-closed translation/pipeline/response, Decision+Token+Verdict preserved), registration (informational/dup+version reject/deterministic), validation (structural, deterministic, NEVER certification) + evidence (deterministic/sanitized/nondeterministic-ids excluded), architecture guards (no gate/authority/policy/audit/executor/gateway/private-signing imports; pure-hash-only; no authorize/execute surface; no parallel models; curated __all__), import-boundary regression (fresh-interpreter: importing mcc_protocol/mcc_adapter_sdk loads NO engine/suite; `from mcc_core import ExecutionGate` still works), reference migration (generic-http on SDK preserves behaviour + traverses real gateway; interop untouched)
    ├── protocol/               ← PR #49 Canonical Governance Protocol tests (54, offline): CanonicalProposal shape/determinism/fail-closed + tamper, GovernanceDecision envelope (wraps Decision, verdicts=mcc_client.Verdict, reason_codes⊆ContractErrorCode), version negotiation (reuses PR#43, unsupported/malformed fail closed), AdapterRegistry (fail-closed, no authority surface), ingress pipeline (ordered stages, router-never-called-on-rejection, gateway-down/expired/capability fail closed, enrichment doesn't touch binding), observability (isolated registry, no secret leak), reconciliation guards (single version axis, same Verdict/Decision objects, one canonicalization/taxonomy), architecture guards (no gate/authority/consensus/executor/signing-authority imports; pure-hash-only from mcc_core.signing; no local authorize/execute/sign surface; gateway only via injected router)
    ├── test_voltagent_quorum.py ← VoltAgent integration MCC-side (7 tests): evaluator quorum signs only executable decisions over the gateway's authoritative payload; ALLOW→genuine EXECUTED, DENY/ESCALATE quorum-refuses, CONSTRAIN clamped-only, forged receipt not-EXECUTED, replay/tamper rejected (real gateway + quorum). TS tests live under integrations/voltagent/tests/
    ├── test_voltagent_signed_agents.py ← VoltAgent quorum with signing agents: real gateway + quorum execute; the forwarded question works once, on one route, for one audience; no vote unless it matches the operation exactly (repeated keys, NaN, other actor/action/resource/context); copied request, revocation
    ├── test_pilot_deployment.py ← VoltAgent pilot deployment (9 tests): fail-closed WITHOUT valid execution authority (no/forged votes, forged approval mandate, untrusted external mandate) + bypass topology (agent has no network path to the external service, holds no operator key; only the gateway bridges the two networks; inline+redis fail-closed). Documents why MCC_ENV=pilot mandate-trust is N/A (consensus + gateway-minted approvals instead)
    ├── test_axflow_clinic_pilot.py ← AXFlow Clinic business pilot (PR #38, 9 tests): four verdicts through the REAL gateway+quorum+receipt-verifying executor→mock clinic (ALLOW book→EXECUTED, DENY medical advice, CONSTRAIN discount 90→20 + priority 3→1 with receipt bound to clamped payload, ESCALATE refund single-use+replay/complaint), direct-bypass-without-authority denied, forged receipt never EXECUTED, compose topology proves agent has no path to clinic-service
    ├── test_mcc_facade.py     ← PR #40 public API contract: `mcc` re-exports mcc_client identically, __all__ parity, facade defines no logic of its own, no misleading local authorize/MCC API, client surface unchanged
    ├── test_version_contract.py ← PR #41: mcc.__version__ == importlib.metadata.version("mcc-core"), PEP 440 valid, single source = mcc._version, client_version distinct = mcc_client version
    ├── test_release_guard.py  ← PR #41: duplicate-version index guard (200 exists / 404 absent / 500 propagates), release input+version confirmation, PEP 440/503, wheel+sdist content validators fail closed (vendored client, missing py.typed, shipped tests/secrets, version mismatch)
    ├── test_artifact_contract.py ← PR #41: build real sdist+wheel, exactly-one-each, content contract, wheel ships only mcc+py.typed, genuine clean install of the built wheel OUTSIDE the checkout (mcc.__file__ in venv, identical MCCClient, runtime==metadata version)
    ├── test_mcc_client_sdk.py ← Python SDK: real-HTTP integration (four verdicts + audit verify vs gateway.app) + controlled-transport units (fail-closed, unknown verdict, timeout/transport, DENY/ESCALATE never execute, CONSTRAIN authoritative payload, replay, ambiguous exec, no unsafe retry, idempotency/correlation propagation)
    ├── examples/test_egress_credentials_governed.py ← secrets resolved only after authorization + durable audit; never in response/audit
    └── opa_test_vectors.json
```

If actual structure differs — update this map, do not guess.

-----

## Before You Change Anything — Self-Check

Before editing any file, answer these four questions:

1. **Does this touch a NIW-sensitive file?** (README.md, DOCTRINE.md, any dated exhibit) → Stop. Ask AX explicitly before proceeding.
1. **Does this introduce HMAC anywhere?** → No. Ed25519 only.
1. **Does this contain the string `mcc-prior-auth`?** → Fix to `mcc-prior-art` before saving.
1. **Does this soften or remove fail-closed behavior?** → No. This is non-negotiable architecture.

If any answer is yes — pause and flag to AX before proceeding.

-----

## Pre-Commit Checklist

Run before every commit:

```bash
# 1. Tests pass
pytest tests/ -v

# 2. No HMAC references introduced
grep -r "HMAC\|hmac" src/ && echo "STOP: HMAC found" || echo "OK"

# 3. No typo in repo name
grep -r "mcc-prior-auth" . && echo "STOP: typo found" || echo "OK"

# 4. No unbuffered audit writes (fsync must be present)
grep -r "fsync" src/audit.py || echo "STOP: fsync missing"

# 5. No fail-open gates (check for default ALLOW on exception)
grep -r "except.*ALLOW\|except.*allow" src/gate.py && echo "STOP: fail-open detected" || echo "OK"
```

All checks green → commit is safe.

-----

## NIW-Protected Files

These files are part of the legal prior art record for AX’s EB-2 NIW petition. They carry timestamps and must not be silently modified:

|File                           |Status     |Rule                                                 |
|-------------------------------|-----------|-----------------------------------------------------|
|`README.md`                    |🔒 Protected|No structural changes without explicit approval      |
|`DOCTRINE.md`                  |🔒 Protected|Wording is legally significant — no paraphrasing     |
|Any file with `Exhibit` in name|🔒 Protected|Do not touch                                         |
|`diagrams/architecture.mmd`    |⚠️ Sensitive|Changes must preserve all four verdict paths visually|

**When in doubt: read, analyze, suggest — but do not write.**

-----

## Advisor Mode

After completing any task, briefly note:

- One thing that could be improved in the code or docs
- One thing that could be automated

This is not optional. AX uses this to find gaps he hasn’t seen yet.