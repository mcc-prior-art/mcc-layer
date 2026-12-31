# MCC-Core MVP — Gateway, Authority Model, and the One Interceptor

> The model proposes.
> MCC-Core decides.
> The gate enforces.
> The audit chain records.

The decision engine, Ed25519 token signing, hash-chained audit, and the
fail-closed gate already existed. The MVP adds the two things that live
*around* the gate and turn it into a product:

1. **An authority model** — how a verdict comes to exist.
2. **One interceptor** — how an action physically passes through the gate.

---

## 1. The hard truth about enforcement (read this first)

A decorator (`@mcc.govern`) and a webhook step (Make/n8n) are **opt-in on
every action**. The agent can simply *not call you* on the dangerous step —
and then MCC is a recommendation, not enforcement. You will have sold
"control" that is bypassed by one line of config.

> **DENY means DENY only when you own the execution path.**

That is why the MVP ships **exactly one** interceptor: the **egress proxy**.
The agent's outbound calls physically pass through it. A DENY is a connection
the upstream never sees. There is no opt-out, because the agent does not own
the path — MCC does.

The other interceptors (MCP proxy, SDK decorator, webhook node) are real and
useful, but they are *distribution*, not *enforcement*. Build them when a
client needs them; never let them be mistaken for the proxy's guarantee.

---

## 2. Authority model — where a verdict comes from

`ALLOW / DENY / ESCALATE / CONSTRAIN` are meaningless without a statement of
*which action requires which authority*. A verdict in MCC-Core does **not**
come from a bare condition like `amount <= 5000`. It comes from a mandate:

> An identity presents an action.
> MCC-Core checks whether that identity holds a **verified mandate** for the
> authority the action requires.
> The verdict follows. The decision is signed. It goes in the journal.

Two declarative pieces (`src/mcc_core/authority.py`), no DSL:

- **Mandate registry** — `identity → [granted authorities (+ constraints, expiry)]`.
- **Action policies** — ordered `action-pattern → required authority → verdicts`:
  - holds a valid mandate, context within its constraints → `on_mandate` (default **ALLOW**)
  - holds a valid mandate, context breaches a constraint → `on_violation` (default **CONSTRAIN**)
  - no valid mandate for the required authority → `without_mandate` (default **ESCALATE**)
  - `requires: null` (no mandate can ever authorize, e.g. irreversible delete) → `without_mandate` (set to **DENY**)
  - no policy matches → **DENY** (deny-by-default)

On a pilot this is hardcoded for one client: `gateway/pilot_policy.py`. When
the second client arrives, that file forks — the engine, gateway, and
interceptor do not.

The exact authority config is hashed (`policy_hash`) and embedded in every
decision token, so a token is cryptographically bound to the policy that
produced it; the execution gate rejects tokens issued under any other policy.

---

## 3. The gate as a service

`gateway/app.py`

```
POST /evaluate   {identity, action, context}
              -> {decision, reason, signature, audit_id,
                  decision_token, constraints, enforce, ...}
GET  /verify     -> recompute the audit hash chain, report integrity
GET  /export     -> hand the signed append-only log to an auditor
GET  /health
```

- ALLOW / CONSTRAIN return an **Ed25519-signed decision token**; DENY /
  ESCALATE never do (no token, no execution).
- Every evaluation is written to the append-only hash-chain audit log
  **before** any authority is released. Audit-write failure → DENY.
- Token-issuance failure → DENY (downgrade is itself audited).

### Two modes

| Mode      | `enforce` | Behavior                                                        |
|-----------|-----------|-----------------------------------------------------------------|
| `inline`  | `true`    | The interceptor enforces. DENY/ESCALATE block.                  |
| `observe` | `false`   | Decisions are computed and recorded, **not** enforced.          |

`observe` lets a client run MCC in shadow over real traffic, build the audit
record, and see exactly what *would* have been blocked — before it is trusted
to block. Set per deployment (`MCC_GATEWAY_MODE`) or per request (`mode`).

---

## 4. The interceptor — egress proxy

`egress_proxy/` (full specification: `docs/enforced-http-egress-proxy.md`)

```
agent --> POST /v1/http/execute {actor, method, url, headers, body, ...}
              |
              +-- canonical action: method + scheme + host + port + path +
              |     query + governed headers + body
              +-- authority verdict over that whole action
              +-- signed token bound to its hash, verified by ExecutionGate
              |     (Ed25519 signature + audience + expiry + payload hash +
              |      single-use nonce)
              +-- ALLOW            -> exactly that request is sent
              +-- CONSTRAIN        -> only the clamped request is sent
              +-- DENY / ESCALATE  -> nothing is sent
```

- The caller authenticates with its OWN registered credential (`X-API-Key`);
  `actor` must equal that principal (`docs/AGENT_IDENTITY.md`, F1b).
- An empty host allow-list denies every host.
- A query parameter whose name is not in `MCC_EGRESS_ALLOWED_QUERY_PARAMS` is
  denied; by default none is allowed. URL paths and JSON body fields have lists
  too, required in enforcement mode. The lists cover names, not values.
- The proxy only owns the path if the network leaves the agent no other way
  out. `docs/enforced-http-egress-proxy.md` describes the deployment and its
  limits.

**Removed: the first MVP interceptor** (`interceptors/egress_proxy.py`). It
mapped a request to an action name and governed only the JSON body. The
destination host, the query string and the method were not part of the
decision, the token or the audit record: with a wildcard route, one `ALLOW`
covered the same body sent to any host the caller named in `X-MCC-Target`.
The egress proxy above binds all of them. There is no compatibility shim: a
deployment that ran `uvicorn interceptors.egress_proxy:app` must move to the
egress proxy, whose request format is different.

### Run the end-to-end demos

```bash
python examples/enforced_egress_agent.py          # four verdicts, replay, tamper, no bypass
python examples/transaction_governance_demo.py    # once-only execution, cumulative ceiling
```

Both assert their outcomes, exit non-zero on any miss, and run in the `smoke`
CI job.

---

## Known limitations (honest list)

- **Constraint rewriting covers numeric clamps only.** `max_`/`min_` on a
  present numeric field are clamped (this is what CONSTRAIN applies). An
  `allowed_` violation or a missing/non-numeric field has no safe value to
  invent, so it fails closed to **DENY** rather than forwarding something
  non-conforming. Richer, action-specific rewriting (e.g. currency, recipient
  allowlists) is future work.
- **Unsupported constraint keys fail closed (R3 remediation).** Only
  `max_<field>`, `min_<field>` and `allowed_<field>` exist, with exact
  lowercase operators, a dotted `[A-Za-z0-9_-]` field path and typed bounds
  (see `docs/SIGNED_MANDATES.md`). Any other key, or a malformed structure,
  makes the whole constraint set invalid:
  - signed and approval-minted mandates: `MALFORMED_MANDATE_CONSTRAINTS`
    (DENY);
  - config policy (`AuthorityModel`): DENY regardless of the policy's
    `on_violation`;
  - loading such a policy (`MandateRegistry`): refused at startup;
  - `POST /approvals`: HTTP 422.

  Before R3, such a key was silently ignored.
- **Oversized numbers are unsupported, not exceptions (R3 follow-up).** An
  integer outside the IEEE-754 double range, such as a 401-digit JSON
  literal, cannot be compared, clamped or hashed in the double domain the
  pipeline uses. Such an integer is never authorized or clamped. Where it
  appears:
  - in a constraint bound, it makes the set invalid, as above;
  - as a constrained value, it is a violation and is never clamped;
  - as a payment `amount`, robotics `force` or infrastructure `replicas`, it
    is a `PROFILE_ERROR` DENY;
  - in `main.py`, it is an input-validation DENY, before any policy engine
    runs;
  - as a delegation ceiling or amount, it is a DENY.

  Before this fix, `math.isfinite()` and `float()` raised `OverflowError`:
  HTTP 500 on `POST /approvals` and `/mandates/execute`, with no actuation.
- **Numeric constraints require finite numbers (R2 remediation).** A
  `max_`/`min_` value or bound that is NaN, `+inf` or `-inf` is a violation.
  It is never clamped, so it fails closed to **DENY**. Every ordered
  comparison with NaN is False, so before this fix NaN read as "within the
  cap". A `max_<field>` with no explicit `min_<field>` also bounds a
  non-negative quantity: a value below `0` is a violation and is never
  "clamped up". An explicit `min_<field>` sets the lower bound instead, and
  may be negative. The payment profile rejects a non-finite or negative
  `amount`, including the strings `"nan"`, `"inf"` and `"-1e9"` that `float()`
  would otherwise accept. Delegation and the `main.py` local-fallback policy
  apply the same finite / non-negative rule. Valid boundaries are unchanged:
  `0`, the exact cap, and a finite over-cap value still CONSTRAINs to the cap.
  A **boolean is not a number**. Before the fix, `true`/`false` were checked
  as `1`/`0` while the actuator received the boolean itself. A payment amount
  that is a bool, `null`, a list or object, or an unparseable string is now a
  clean `PROFILE_ERROR` DENY instead of an unhandled exception. Parseable
  numeric strings such as `"4999.99"` and `"1_000"` still work, and the parsed
  value is what executes. `main.py` validates a `send_payment` amount (present,
  numeric, finite, non-negative, not a bool) **before** OPA or the local
  fallback is consulted, so no policy engine can turn a malformed amount into
  an ALLOW token. NaN or Infinity anywhere in `args` is no longer an HTTP 500
  from the OPA adapter: it is a DENY. The canonical `policies/mcc.rego`
  ALLOW/ESCALATE payment rules require `is_number(amount)`, and ALLOW also
  requires `amount >= 0`. That Rego change is checked statically here: no OPA
  binary runs in this repo's test suite or CI.
- **Action names are identifiers, not URL fragments (R4 remediation).** The
  governed upstreams POST to `{base}/{action}`. An action must therefore be
  dot-separated ASCII `[A-Za-z0-9_-]` segments, at most 128 characters
  (`mcc_core.action_name`). Anything else is `INVALID_ACTION_NAME` (DENY),
  refused before authority evaluation and again inside each URL-building
  upstream, with zero outbound requests.

  This is not encoding: a Starlette receiver decodes `%2F` back into `/`. The
  egress proxy (`/v1/http/execute`) is unaffected: its action is the fixed
  `http.egress`, and its URL is the governed, SSRF-checked object itself.
- **Replay protection backend is selectable.** The proxy's `ExecutionGate`
  picks its nonce registry from the environment (`nonce_registry_from_env`):
  `MCC_NONCE_BACKEND=memory` (default) uses the single-process
  `InMemoryNonceRegistry`; `MCC_NONCE_BACKEND=redis` + `MCC_REDIS_URL` uses
  `RedisNonceRegistry`, whose atomic `SET NX EX` on a shared Redis rejects
  replays **across every proxy/gate instance**. Multi-instance enforcement
  deployments must select Redis — the registry never silently falls back from
  Redis to in-memory, and an unreachable Redis fails closed (denied), it does
  not downgrade. See `RUNTIME_DEPLOYMENT.md` → *Nonce replay protection*.
- **Observe mode does not enforce.** The gateway computes and records the
  verdict and returns `enforce=false`; what happens to the request is up to
  the caller. The egress proxy has no observe mode: it always enforces.
- **Pilot mandates are hardcoded.** Intentional for one client; needs a
  verifiable mandate store (each mandate itself signed) before multi-tenant.
