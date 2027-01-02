# MCC-Core Runtime Deployment

Operational notes for running the MCC-Core runtime (`main.py` + `src/mcc_core/`)
outside of development. The runtime is fail-closed by design: every condition
listed below resolves to denial, never to silent permission.

> **Pilot quick start:** for a ready-to-run gateway + Redis deployment with
> fail-closed startup, health/readiness, and a deterministic walkthrough of every
> governance path, see **`deploy/pilot/`** and **`deploy/pilot/RUNBOOK.md`**. For
> the architecture (one runtime; ALLOW/DENY/ESCALATE/CONSTRAIN; the
> modified-payload→new-consensus invariant) see
> **`docs/unified-governance-runtime.md`**. The supported Python client is
> **`pilot.client.MCCGatewayClient`**.

---

## Ed25519 signing key (required for production)

`main.py` does not start without `MCC_SIGNING_KEY_PATH`. For local development
`MCC_ALLOW_EPHEMERAL_SIGNING_KEY=true` generates a key at startup instead;
tokens signed with it become unverifiable after every restart. `docker-compose.yml`
sets it. An enforcement deployment refuses to start on such a key.

Generate a persistent key:

```bash
python scripts/generate_signing_key.py /secure/path/mcc_signing_key.pem
```

The script writes a PKCS8 PEM with mode `0600` and prints the base64 public
key for distribution to execution gates. It refuses to overwrite an existing
file.

Mount it in docker-compose:

```yaml
  mcc:
    environment:
      MCC_SIGNING_KEY_PATH: /run/secrets/mcc_signing_key.pem
      MCC_SIGNING_KEY_ID: mcc-core-prod-key-1
    volumes:
      - /secure/path/mcc_signing_key.pem:/run/secrets/mcc_signing_key.pem:ro
```

Key rotation: deploy the new key under a new `MCC_SIGNING_KEY_ID`, add the new
public key to gate trust sets, then remove the old kid from trust sets. A kid
absent from a gate's trust set is effectively revoked (UNTRUSTED_KEY → deny).

---

## Environment variables

| Variable | Default | Notes |
|---|---|---|
| `MCC_SIGNING_KEY_PATH` | *(empty)* | PEM path; empty refuses startup |
| `MCC_ALLOW_EPHEMERAL_SIGNING_KEY` | `false` | development only: generate a key at startup when no path is set |
| `MCC_SIGNING_KEY_ID` | `mcc-core-dev-key-1` | kid embedded in every token |
| `MCC_TOKEN_ISSUER` | `mcc/core` | `iss` claim |
| `MCC_TOKEN_AUDIENCE` | `execution-gate-1` | `aud` claim; gates must be configured with the same value |
| `MCC_TOKEN_TTL_SECONDS` | `60` | token lifetime; also bounds the idempotency cache |
| `MCC_AUDIT_LOG_PATH` | `audit.jsonl` | **set this outside the repo in production** so runtime entries do not mix with the prior-art genesis chain |
| `MCC_POLICY_BUNDLE_PATH` | `policies/mcc.rego` | hashed into every token |
| `MCC_POLICY_EXPECTED_HASH` | *(empty)* | `sha256:…` of the approved policy file (`/health` reports it as `policy_hash`); another file refuses startup. Required in enforcement. It covers the file `main.py` reads: OPA loads its own copy, so deploy both from the same source |
| `MCC_POLICY_ID` | `mcc.rego/v1` | `policy_id` claim |
| `MCC_USE_OPA` | `true` | `false` switches to the non-production local fallback |
| `MCC_OPA_URL` | `http://opa:8181` | |
| `MCC_NONCE_BACKEND` | `memory` | gate replay-protection backend: `memory` (dev/single-instance) or `redis` (multi-instance) |
| `MCC_IDEMPOTENCY_BACKEND` | `memory` | business-operation idempotency backend: `memory` or `redis` |
| `MCC_VELOCITY_BACKEND` | `memory` | velocity/aggregate backend: `memory` or `redis` |
| `MCC_REVOCATION_BACKEND` | `memory` | mandate and agent-credential revocation backend; read by every service with an agent registry: `memory` (dev/single-instance) or `redis` (multi-instance, durable); `MCC_DEPLOYMENT_MODE=enforcement` refuses `memory` — see below |
| `MCC_APPROVAL_BACKEND` | `memory` | ESCALATE approval store backend: `memory` or `redis` |
| `MCC_REDIS_URL` | *(unset)* | required when any backend above is `redis`; the Redis shared by every instance |
| `MCC_ENV` | `dev` | `dev`/`test`/`pilot`; `pilot` requires a valid trust config and refuses unsafe startup |
| `MCC_TRUST_CONFIG` | *(unset)* | path to the multi-issuer trust JSON (public keys only); required in pilot |
| `MCC_DEPLOYMENT_MODE` | `reference` | `reference`/`enforcement`; `enforcement` refuses `MCC_NONCE_BACKEND=memory`, refuses `MCC_REVOCATION_BACKEND=memory`, and refuses the Attester's `DeterministicTestProvider` — a separate, minimal switch from `MCC_ENV` (see `docs/EXECUTION_AUTHORITY_BOUNDARY.md`'s "Production Trust Hardening Phase 1") |
| `MCC_TIME_TRUST_BACKEND` | `local` | The clock every time check uses (`docs/TRUSTED_TIME.md`). `redis`: Redis `TIME` of `MCC_REDIS_URL`, each sample checked for round trip, skew against this process and rollback (`MCC_CLOCK_MAX_ROUND_TRIP_SECONDS` 2, `MCC_CLOCK_MAX_SKEW_SECONDS` 5, `MCC_CLOCK_ROLLBACK_TOLERANCE_SECONDS` 1); a failed sample fails the operation closed. Used by the gateway, egress proxy and `main.py` alike. **Enforcement refuses `local`.** Redis TIME is a shared reference, not authenticated UTC |
| `MCC_ATTESTER_PROVIDER_CLASS` | *(unset)* | dotted import path to the operator's trusted `AssessmentProvider` subclass; required by `python -m mcc_attester_service` when `MCC_DEPLOYMENT_MODE=enforcement` |
| `MCC_MANDATE_TENANT_MODE` | `strict` | V05: `strict` requires every signed mandate to carry a `tenant_id` equal to `MCC_GATEWAY_TENANT_ID` (missing/empty/malformed/mismatched → BLOCKED). `legacy-unscoped` accepts claimless mandates in any tenant and **provides no tenant isolation** for them (migration only). Any other value refuses startup. See `docs/SIGNED_MANDATES.md` → *Tenant binding* |
| `MCC_AGENT_IDENTITY_MODE` | `strict` | V05 part 2: `strict` requires a registered per-agent credential on `POST /mandates/execute`, `POST /approvals` and `POST /approvals/{id}/execute`; the authenticated principal must equal `actor` and the signed mandate `subject`, and the shared `MCC_GATEWAY_API_KEY` cannot act as an agent there. `legacy-shared-key` restores the caller-asserted `actor` and **provides no protection against within-tenant impersonation** (migration only). Any other value refuses startup. See `docs/AGENT_IDENTITY.md` |
| `MCC_AGENT_CREDENTIALS_CONFIG` | unset | Path of the per-agent credential registry (`{"agents": [{credential_id, tenant_id, principal_id, key_sha256, status}]}`, hashes only; provision with `scripts/generate_agent_credential.py`). Unset → no registered agents, so identity routes fail closed (403). Malformed or ambiguous (duplicate key/credential id, shared key also registered) refuses startup. Read at startup: restart after adding a credential; revoking works without one (`docs/AGENT_IDENTITY.md`) |
| `MCC_DELEGATION_OWNER_BUDGETS_CONFIG` | unset | F6: JSON file of cumulative limits per (tenant, owner, purpose, currency), shared by every delegation of that owner (`docs/VERIFIABLE_DELEGATION.md`, "Owner-scope budget"). Set → a delegation with no matching entry is refused. **Required in enforcement** when `MCC_DELEGATION_OWNER_TRUST_CONFIG` is set |
| `MCC_REGISTRY_BUNDLE_PUBLIC_KEY` | unset | F2: file with the base64 Ed25519 public key of the operator's provisioning key. Set → `MCC_AGENT_CREDENTIALS_CONFIG` and `MCC_OPERATOR_CREDENTIALS_CONFIG` must be signed registry bundles (`scripts/sign_registry_bundle.py`); a forged, altered, wrong-kind or older bundle refuses startup. **Required in enforcement** whenever a registry is configured (`docs/AGENT_IDENTITY.md`, "Signed registry bundles") |
| `MCC_REGISTRY_VERSION_BACKEND` | `memory` | F2: where the highest loaded bundle version is kept (rollback protection). `redis` (uses `MCC_REDIS_URL`) shares it across services and restarts; enforcement refuses `memory`; unreachable Redis refuses startup |
| `MCC_AGENT_SIGNATURE_AUDIENCE` | unset | Name of this deployment in signed agent requests; a different one per service. Required once an agent is registered with a `public_key` (`docs/AGENT_IDENTITY.md`, "Signed requests") |
| `MCC_OPERATOR_CREDENTIALS_CONFIG` | unset | Registry of operators (`{"operators": [...]}`, public keys only) who sign their requests; also for the egress proxy. Set → the shared operator key must be empty and `MCC_AGENT_SIGNATURE_AUDIENCE` is required; audit records name the operator (`docs/AGENT_IDENTITY.md`, "Operators that sign") |
| `MCC_REQUIRE_SIGNED_AGENTS` | `false` | `true` refuses startup while an active registered agent has a bearer key |
| `MCC_APPROVER_SIGNING_KEY_PATH` | *(empty)* | PEM for the approval signer; empty = ephemeral dev approver key |
| `MCC_APPROVER_KEY_ID` | `mcc-approver-1` | kid for the approver key |
| `MCC_UPSTREAM_BASE` | *(unset)* | upstream base URL governed execution forwards to (via the coordinator only) |
| `MCC_GATEWAY_OPERATOR_API_KEY` | *(empty)* | operator boundary for approve/deny/revoke/trust admin; empty disables operator actions (fail closed) |
| `MCC_API_KEY` | `demo-key` | replace in production |

---

## Nonce replay protection (gate backend)

Every execution gate consumes the decision token's single-use nonce before
authorizing. The backend is selected by `MCC_NONCE_BACKEND`:

| Backend | Class | Use |
|---|---|---|
| `memory` (default) | `InMemoryNonceRegistry` | development, single-instance pilots — rejects replays **within one process only**; not shared, not durable |
| `redis` | `RedisNonceRegistry` | production / multi-instance — atomic `SET NX EX` on a shared Redis rejects replays **across every gate instance** |

```yaml
  egress-gate:
    environment:
      MCC_NONCE_BACKEND: redis
      MCC_REDIS_URL: redis://redis:6379/0
```

**No silent fallback.** Selecting `redis` without a usable `MCC_REDIS_URL`
raises `NonceConfigError` at startup — the process refuses to run with
unshared, non-durable replay state. At request time, an unreachable or slow
Redis (operation timeout), or any indeterminate reply, resolves to a denied
nonce, never to a downgrade to in-memory mode.

**TTL.** The nonce record's TTL is derived from the token's validity window
(remaining lifetime + a clock-skew margin) and clamped to safe bounds, so the
nonce always outlives the token it protects. The configured
`nonce_ttl_seconds` on the gate is the upper bound and must be `>=` the token
TTL.

---

## Fail-closed behavior under failure

| Failure | Behavior |
|---|---|
| OPA unreachable / invalid response | decision = DENY |
| Policy bundle missing or unreadable | decisions still computed, but **no tokens issued** → no execution |
| Audit log write fails | decision downgraded to DENY |
| Audit log truncated, rewritten or replaced (it no longer holds the record named in `<log>.head`) | writes are refused, so nothing is authorized; keep both files together when moving a log |
| `main.py`: an `idempotency_key` reused for a different action, resource or args while its cached answer is live | DENY (`IDEMPOTENCY_KEY_CONFLICT`), no token, audited; the original answer stays cached |
| Token issuance fails | decision downgraded to DENY (downgrade is audited) |
| Redis unavailable / timeout / indeterminate reply at the gate | nonce state unknown → token rejected (never a fallback to in-memory) |
| `MCC_NONCE_BACKEND=redis` with no `MCC_REDIS_URL` | startup error (`NonceConfigError`), not a silent in-memory downgrade |
| Idempotency registry unavailable / indeterminate | reservation denied → operation blocked before execution |
| `MCC_IDEMPOTENCY_BACKEND=redis` / `MCC_VELOCITY_BACKEND=redis` with no `MCC_REDIS_URL` | startup error, not a silent in-memory downgrade |
| `MCC_ENV=pilot` with missing/invalid/empty `MCC_TRUST_CONFIG` | startup refused (`TrustConfigError`); no fallback to a development key |
| `MCC_DEPLOYMENT_MODE=enforcement` with `MCC_NONCE_BACKEND=memory` (explicit or default) | startup error (`NonceConfigError`), not a silent downgrade to volatile replay state |
| `MCC_DEPLOYMENT_MODE=enforcement` with `MCC_IDEMPOTENCY_BACKEND=memory` (explicit or default) | startup error (`IdempotencyConfigError`); no silent downgrade to per-process, non-durable logical-operation state |
| `MCC_DEPLOYMENT_MODE=enforcement` with `MCC_REVOCATION_BACKEND=memory` (explicit or default) | startup error (`RevocationConfigError`); a revoked-but-not-yet-expired mandate must not become valid again after a restart or on an instance that never observed the revocation |
| `MCC_DEPLOYMENT_MODE=enforcement` for `python -m mcc_attester_service` with no/invalid/test `MCC_ATTESTER_PROVIDER_CLASS` | startup refused (`AttesterServiceConfigError`); the `DeterministicTestProvider` is never silently substituted |
| `MCC_DEPLOYMENT_MODE=enforcement` with development settings in the gateway, `main.py` or the egress proxy | startup refused (`EnforcementConfigError`, listing every problem, never a key value); see *Enforcement startup checks* |
| Unknown issuer / unknown kid / disabled issuer / expired or revoked key | mandate verification denies with the specific trust status |
| Operator action without/with wrong `X-Operator-Key` | 403 (operator boundary), never executed |
| Governed execution with unverifiable mandate/approval | BLOCKED before the upstream is reached (no second execution path) |
| Velocity registry unavailable | capacity unreservable → operation blocked (no over-spend) |
| Audit-before-actuation write cannot be confirmed | operation blocked, reserved capacity released |
| Executor raises after durable dispatch commitment, or succeeds but `EXECUTED` cannot be durably persisted | idempotency key marked `UNKNOWN` (never freed/released); reported fail-closed as `EXECUTION_FAILED`; blocks every further admission on that key until independently verified positive evidence resolves it (see `docs/DURABLE_OPERATION_SAFETY.md`) |
| Substituted actor / resource / transaction / beneficiary / amount / currency | `BINDING_MISMATCH` or `PAYLOAD_HASH_MISMATCH` → rejected at the gate |
| Token expired / nbf in future / wrong audience / unknown kid / any hash mismatch | rejected at the gate |

### Enforcement startup checks

With `MCC_DEPLOYMENT_MODE=enforcement` each service refuses to start when:

| Service | Refused |
|---|---|
| all three | an API key that is empty, published in this repository (`demo-key`, `agent-key`, …), a `change-me…` placeholder, or shorter than 16 characters; no persistent signing key |
| gateway, egress proxy | a set operator key that fails the same check or equals the agent key |
| gateway | `MCC_GATEWAY_MODE` other than `inline`; no `MCC_APPROVER_SIGNING_KEY_PATH`; `MCC_REQUIRE_AUDIT_INTEGRITY` switched off; an audit log that is tampered with, missing or empty (see below) |
| every service that reads them | `MCC_AGENT_IDENTITY_MODE=legacy-shared-key`; `MCC_MANDATE_TENANT_MODE=legacy-unscoped` |
| `main.py` | no `MCC_POLICY_EXPECTED_HASH`; `MCC_USE_OPA=false`; consensus configured with a `MCC_GOVERNANCE_BACKEND` other than `redis` |
| egress proxy | plain HTTP allowed, or `MCC_EGRESS_ALLOW_LOOPBACK` on; `MCC_EGRESS_ALLOWED_PATHS` or `MCC_EGRESS_ALLOWED_BODY_FIELDS` not set; `MCC_EGRESS_MAX_REFUSALS=0` |
| gateway, egress proxy | `MCC_APPROVAL_MAX_REQUESTS=0` |

**Audit integrity is always on in this mode.** The gateway verifies the whole
audit chain at startup and then periodically, and issues no authority while the
chain is not verified (`docs/AUDIT_INTEGRITY_ENFORCEMENT.md`). For the first
start with a new, empty log set `MCC_AUDIT_INTEGRITY_ALLOW_EMPTY_BOOTSTRAP=1`
once, then remove it: with the default `memory` backend, a restart that still
carries the flag would accept a deleted log as a new one. With several workers
use `MCC_AUDIT_INTEGRITY_BACKEND=redis`. `main.py` and the egress proxy do not
have this control.

In this mode the gateway also ignores a per-request `mode`: every verdict is
returned as `inline` with `enforce=true`. `reference` mode is unchanged.

**Not covered.** The checks reject known-bad values; they do not measure key
strength. `MCC_APPROVAL_BACKEND`, `MCC_VELOCITY_BACKEND` and
`MCC_CHALLENGE_BACKEND` may still be `memory`. The egress proxy's approval
signer is always generated at startup. The deprecated `server/app.py` has no
such check.

None of these conditions are configurable to fail open.
