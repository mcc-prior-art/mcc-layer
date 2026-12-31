# Transaction Governance — Five Distinct Protections

MCC-Core layers five *different* guarantees around an executed operation. They
are often conflated; they are not the same, and each fails closed independently.

| Layer | Question it answers | Scope | Backed by |
|---|---|---|---|
| **1. Nonce replay protection** | Has *this exact token* already been used? | One decision token | `RedisNonceRegistry` / `InMemoryNonceRegistry` |
| **2. Business-operation idempotency** | Has *this business operation* already executed (even via a different token)? | One `idempotency_key` | `RedisIdempotencyRegistry` / `InMemory…` |
| **3. Transaction binding** | Is this the *exact authorized operation* (actor, resource, transaction, payload, payment fields)? | One token ↔ one operation | Ed25519 signature + `payload_hash` + gate binding |
| **4. Velocity limits** | Too many actions / too much volume / too many new destinations in a window? | An aggregate over a window | `RedisVelocityRegistry` / `InMemory…` |
| **5. Aggregate limits (anti-splitting)** | Can several individually-valid transactions together breach a ceiling? | A cumulative ceiling across transactions | atomic reservation in the velocity registry |

A nonce stops a *token* being replayed. It does **not** stop a *second, freshly
signed token* re-running the same payment — that is what idempotency (2) is for.
Neither stops *four different* valid payments from together exceeding a ceiling —
that is what aggregate reservation (5) is for. Keeping these separate is the
point of this document.

---

## Domain-neutral by design

The decision token model is generic. Every token carries:

```
transaction_id, idempotency_key, actor_id, resource_id, action,
payload_hash (canonical), policy_hash, auth_claims (optional, opaque)
```

None of these are payment-specific. Payment fields — **source, beneficiary_id,
amount, currency** — are introduced only by an *action-specific profile*
(`PaymentProfile`), and they travel in two signature-covered places:

* inside the **canonical payload** (so `payload_hash` covers them), and
* inside the opaque **`auth_claims`** map on the token (so the signature covers
  them as first-class authorization facts).

Non-payment actions use the generic `ActionProfile`, carry no payment
vocabulary, and are completely unaffected. New domains add a profile, not a
change to the universal token.

---

## Transaction binding (3) — what a substitution looks like

* Changing **amount, currency, beneficiary, or source** changes the canonical
  payload → `payload_hash` mismatch → `PAYLOAD_HASH_MISMATCH` deny.
* Changing **actor, resource, or transaction_id** between what was authorized
  and what is executed → `BINDING_MISMATCH` deny at the gate (the gate compares
  the operation's identity to the token's signed claims).
* The token itself cannot be edited — every claim is under the Ed25519
  signature.

A token that does not carry a given field is simply *not bound* on it (an
authentic `None`, also under the signature, so it cannot be stripped to
downgrade); generic actions therefore keep working.

### One transaction, one dispatch

A `transaction_id` names one business transaction of one tenant, actor, action
and resource. It is dispatched **once**, whatever `idempotency_key` it is sent
under. A second attempt gets `BLOCKED` with `TRANSACTION_ALREADY_USED`:

* after success, because it would be a duplicate;
* after a crash (outcome `UNKNOWN`), because the first attempt may have worked.
  Reconcile it; do not resend it under a new key.

An attempt that was blocked before dispatch (velocity limit, expired token,
unwritable audit log) does not use the transaction up. Use a new
`transaction_id` for a new transaction. Without a `transaction_id` only the
idempotency key protects against duplicates.

With the in-memory idempotency backend the coordinator restores past dispatches
from the audit chain after a restart, and executes nothing if that chain does
not verify. Velocity counters are not restored: use Redis where they matter.

---

## The execution order (and why it is fixed)

`EnforcementCoordinator.enforce` runs one fixed sequence; nothing may execute
out of order:

```
a. validate the decision token + exact operation binding   (ExecutionGate)
b. consume the one-time nonce                               (ExecutionGate)
c. atomically admit the logical operation                   (IdempotencyRegistry)
d. atomically reserve velocity / aggregate capacity         (VelocityRegistry)
e. durably record the pre-enforcement decision              (audit-before-actuation)
f. durably commit dispatch ownership -- the point of no return (IdempotencyRegistry)
g. execute                                                  (the executor / forward)
h. durably record the outcome: EXECUTED, or UNKNOWN on any exception or
   unconfirmed-success persistence failure                  (audit + IdempotencyRegistry)
```

Any **indeterminate infrastructure failure strictly before (f)** — a registry
that cannot admit, an audit write that cannot be confirmed, a velocity
reservation that fails — fails closed: the operation does not run and every
capacity/logical-operation reservation already held is released (safe,
because no external call could possibly have been attempted yet). Once (f)
has durably committed, a raise, timeout, disconnect, or persistence failure
at (g)/(h) is **never** treated as safe to release: the operation moves to
`UNKNOWN` and stays there, blocking any further admission, until
independently verified positive evidence resolves it (see
``docs/DURABLE_OPERATION_SAFETY.md`` — this is the Round 17 fix for the
exact defect class of releasing ownership after an ambiguous post-dispatch
failure).

### Idempotency lifecycle

```
(absent) --reserve--> RESERVED --commit_dispatch--> DISPATCH_OWNED
                          |                                |
                          +--release--> (absent)            +--mark_executed--> EXECUTED   (terminal)
                          (retryable; pre-dispatch only)     +--mark_unknown-----> UNKNOWN
                                                                                     |
                                                                    resolve_unknown  |  (positive external
                                                                    (reconciliation) |   evidence only)
                                                                                     v
                                                                                  EXECUTED
```

Only `RESERVED` — the pre-dispatch state — carries a TTL, so a crashed
holder's reservation is recovered when the TTL lapses (stale-RESERVED
recovery) precisely because no external call could have happened yet.
`DISPATCH_OWNED`, `UNKNOWN`, and `EXECUTED` carry no such TTL and never
expire back into an admittable state: `EXECUTED` is durable and survives
restarts (a completed operation cannot re-run after a process bounce), and
`UNKNOWN` is equally durable — it blocks every further admission attempt,
however freshly and validly authorized, until reconciliation (never a blind
retry) resolves it. Every state-mutating call is fenced by the exact
generation token `reserve` issued, so a stale/superseded caller can never
mutate a newer generation's record. Full detail, the durability model, and
the exactly-once safety argument: ``docs/DURABLE_OPERATION_SAFETY.md``.

---

## Anti-splitting (5)

Velocity capacity is *reserved atomically before execution*. Each reservation is
serialized by the backend (atomic `SET NX` / `INCR` / `INCRBYFLOAT`), and any
reservation that would cross a ceiling is refused and refunded. Concurrent
requests therefore cannot independently pass the same remaining limit, and four
individually-valid `4000` payments cannot bypass a `10000` cumulative ceiling —
the fourth (or third) reservation is the one refused. Because the cumulative
counter is keyed by aggregation dimensions (actor, source, …) and not by token,
the ceiling holds across *separately-signed* transactions.

---

## Configuration

| Concern | Backend env | Notes |
|---|---|---|
| Nonce | `MCC_NONCE_BACKEND` = `memory`\|`redis` | + `MCC_REDIS_URL` for redis |
| Idempotency | `MCC_IDEMPOTENCY_BACKEND` = `memory`\|`redis` | + `MCC_REDIS_URL` |
| Velocity | `MCC_VELOCITY_BACKEND` = `memory`\|`redis` | + `MCC_REDIS_URL` |

Selecting `redis` without `MCC_REDIS_URL` raises at startup — there is **no
silent fallback** to in-memory state in an enforcement deployment. A Redis
outage at request time denies, it does not downgrade. Velocity ceilings for the
pilot are defined in `gateway/pilot_policy.py` (`PILOT_VELOCITY`).

See also `docs/MVP_GATEWAY.md` (gateway + egress proxy) and
`RUNTIME_DEPLOYMENT.md` (operational env vars).
