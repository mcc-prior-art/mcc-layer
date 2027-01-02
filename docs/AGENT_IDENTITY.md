# Per-agent identity and mandate subject binding (V05, part 2)

> Remediation following an internal adversarial assessment
> (`security/redteam-assessment-r1` @ `cb5bd33`, finding V05). This is not an
> independent audit, and it is not a claim of complete security.

## The problem this closes

PR #134 bound every signed mandate to a tenant. Within a tenant, though, the
governance HTTP API authenticated only the **tenant**:
- one shared agent `X-API-Key` per mount;
- `actor` was a request field.

Reproduced on `main` @ `1f0bd3a` through real HTTP authentication:

| Step | Caller | Result |
|---|---|---|
| Agent A executes its own tenant-bound mandate | shared tenant key | EXECUTED (control) |
| Agent B presents A's copied mandate with `actor=A` | **the same** shared tenant key | **EXECUTED**: impersonation |
| Agent B presents it with `actor=B` | shared key | BLOCKED `SUBJECT_MISMATCH` |
| Agent B creates an approval naming `actor=A`; an operator approves; B executes it as A | shared key | **EXECUTED** |

The only prerequisites were the tenant's shared key, which every agent of the
tenant holds, and a copy of A's mandate JSON.

## The contract

**Credential resolution is server-controlled.** `gateway/agent_identity.py`
maps a presented `X-API-Key` to exactly one `(tenant_id, principal_id)`
through a registry file. Identity is **never** derived from:
- `actor`, or any other body field (the strict request schema rejects unknown
  fields with 422);
- the mandate's contents;
- any other header.

**Identity routes** are `POST /mandates/execute`, `POST /approvals` and
`POST /approvals/{id}/execute`. On these routes:
- The key must be a **registered, active** credential of the mount's tenant.
  The result is the trusted `AuthenticatedAgent`.
- The mount's **shared tenant key grants no identity**:
  `403 AGENT_IDENTITY_REQUIRED`.
- Rejected credentials:
  - unknown, missing or empty key → `401 INVALID_API_KEY`;
  - revoked → `403 AGENT_CREDENTIAL_REVOKED`;
  - another tenant's credential → `403 AGENT_CREDENTIAL_WRONG_TENANT`.
- The authenticated principal must equal `actor`, otherwise
  `BLOCKED AGENT_PRINCIPAL_MISMATCH`. After signature verification it must
  also equal the signed mandate `subject` (`SUBJECT_MISMATCH` /
  `AGENT_SUBJECT_MISMATCH`).
- On `POST /approvals`, an agent may request approval **only for itself**
  (`403`, and no record is created). The approval mandate is minted for the
  request's actor, so this stops an agent from obtaining authority in another
  agent's name upstream.

**Every refusal happens before** any decision token, approval consumption,
idempotency reservation, audit `pre_actuation` record or actuator call. A
rejected attempt therefore never blocks a later legitimate retry with the same
idempotency key.

**Unchanged:**
- PR #134 strict tenant binding;
- R1–R4;
- exact-operation binding, signatures and replay protection;
- audit-before-actuation;
- durable UNKNOWN/reconciliation;
- single-use approvals.

## What this does NOT prevent

- **Theft of an agent's own bearer key.** Unless the agent signs its requests
  (*Signed requests*), whoever presents agent A's key *is* A to the gateway. This contract authenticates credentials; it is not proof
  of possession, and it is not hardware-bound. The response to a leaked key
  is rotation and revocation (below). Deployments must deliver each key only
  to its own agent (see *Credential distribution*).
- **Non-identity routes are not covered.** See the route coverage matrix.

## Configuration

| Setting | Default | Meaning |
|---|---|---|
| `MCC_AGENT_IDENTITY_MODE` | `strict` | `strict`: identity routes require a registered per-agent credential. `legacy-shared-key`: the shared tenant key is accepted there with a caller-asserted `actor`. That is the pre-remediation behaviour and provides **no protection against within-tenant impersonation**; registered credentials are still enforced. Any other value refuses startup. |
| `MCC_AGENT_CREDENTIALS_CONFIG` | unset | Path of the registry JSON. Unset means no registered agents, so every identity request fails closed with 403. A malformed or ambiguous file refuses startup. |

Registry format (only SHA-256 hashes are stored; never raw keys):

```json
{"agents": [
  {"credential_id": "cred-payments-bot-1", "tenant_id": "pilot",
   "principal_id": "agent/payments-bot",
   "key_sha256": "<sha256 hex of the raw key>", "status": "active"}
]}
```

**Fail-closed loading.** All of the following refuse to load; there is never a
partial registry:
- unknown or missing fields;
- an empty or padded id;
- a hash that is not 64 lowercase hex characters;
- a `status` other than `active`/`revoked`;
- a duplicate `key_sha256`, i.e. one key for two principals;
- a duplicate `credential_id`.

## Signed requests (no bearer key)

A bearer key identifies whoever presents it, so a copy from a log, a proxy or an
environment dump is the agent's identity. An agent registered with a
`public_key` has no such secret: it signs every request, and the server holds
only the public half.

```bash
python scripts/generate_signing_key.py agent.pem      # on the agent's host; prints the public key
python scripts/generate_agent_credential.py --config secrets/agents.json \
    --tenant-id pilot --principal-id agent/payments-bot --public-key <base64>
```

```python
from mcc_client import MCCClient
from mcc_client.request_signing import RequestSigner
signer = RequestSigner.from_pem_file("agent.pem", credential_id="cred-…", audience="gateway-prod")
client = MCCClient(url, request_signer=signer)
```

`RequestSigner(sign=…)` takes any function that signs bytes, so the key can stay
in a sidecar, TPM or KMS.

| Setting | Meaning |
|---|---|
| `MCC_AGENT_SIGNATURE_AUDIENCE` | Name of this deployment. Required once a signing agent is registered. Use a different one per service, so that a request to one is worthless at another. |
| `MCC_REQUIRE_SIGNED_AGENTS=true` | Refuses to start while any active registered agent has a bearer key. |

**What is signed** (header `MCC-Agent-Signature`, format in
`mcc_core/agent_signature.py`): credential id, audience, method, path and query,
SHA-256 of the body, issue time, expiry (at most 60 s) and a unique id. The body
contains the action, payload, transaction, idempotency key and the mandate,
approval or votes, so all of them are covered.

**Accepted by** the gateway (mandate, approval, consensus, `/evaluate`,
`/verify`, proposal routes), the egress proxy, `main.py` and the Pilot Execution
API. A refusal is 401 (`AGENT_SIGNATURE_*`), or 403 for a revoked credential,
before the application sees the request.

**Replay.** Each id is claimed once in the nonce registry (`MCC_NONCE_BACKEND`).
If the registry cannot answer (Redis down or timed out), the request is refused
with `503 AGENT_SIGNATURE_STORE_UNAVAILABLE`, not as a replay, so an outage is
not mistaken for an attack (same for operators).
Several gateway instances need Redis; so does an enforcement deployment. With
the in-memory backend a request captured less than about a minute before a
restart could be sent again after it.

**Behind a proxy** the path, query and body must arrive as the client sent them.

**VoltAgent and its evaluator quorum.** The TypeScript client signs too
(`integrations/voltagent/src/request-signing.ts`), and the three VoltAgent
composes run signing agents only:
`deploy/pilot/provision_credentials.py` writes each agent's key pair
(the gateway package itself never handles private keys), and the gateway and the quorum require signatures.

The quorum evaluates every operation at the gateway before it votes. It used to
do so with the agent's bearer key, which let whoever controlled the quorum act
as the agent. A signing agent instead signs that one `/evaluate` request for the
gateway and puts it in the vote request (`evaluate_request`: exact body and
signature). The quorum refuses it unless it asks about exactly the operation to
vote on, passes it on byte for byte, and cannot use it again or anywhere else.

| Agent setting | Meaning |
|---|---|
| `MCC_AGENT_SIGNATURE_AUDIENCE` | The gateway's audience. |
| `MCC_QUORUM_URL`, `MCC_QUORUM_SIGNATURE_AUDIENCE` | The evaluators and each one's own `MCC_AGENT_SIGNATURE_AUDIENCE`, separated by commas, in the same order. |

**One key per evaluator.** The composes run three evaluators in three containers.
Each has only its own key; the gateway has the public halves. The agent asks each
of them with a request of its own. Before, one container held all evaluator keys,
and the gateway, which counts the votes, could read them as well. The evaluators
run the same code and take the verdict from the same gateway: this protects the
keys from each other, it does not add independent judgement.

An existing pilot moves over on the next `make pilot-up`: the provisioner
replaces each bearer credential with a signing one, and the old key stops
working. It refuses to go back.

**Migration.** Per agent: register the public key as a second credential of the
same principal, switch the client, revoke the bearer credential. A credential is
either signing or bearer, never both.

**Not covered**
- A compromised agent process can still sign as itself.
- In the composes the provisioner generates the agent's key and writes it to the
  agent's volume. It never reaches a server, but it is a file, not a TPM or KMS key.
- The in-process demos under `examples/` and the test harnesses use bearer keys.

## Operators that sign

The shared operator key (`X-Operator-Key`) approves for whoever has a copy, the
service itself holds it, and the audit chain cannot say who used it. A registry
of operators replaces it:

```json
{"operators": [{"credential_id": "op-anna-1", "tenant_id": "pilot",
  "principal_id": "operator/anna", "public_key": "<base64>", "status": "active"}]}
```

```bash
python scripts/generate_signing_key.py anna.pem       # by the operator; prints the public key
python scripts/generate_agent_credential.py --operator --config secrets/operators.json \
    --tenant-id pilot --principal-id operator/anna --public-key <base64>
python scripts/signed_request.py --as operator --credential anna.json --audience gateway-prod \
    POST https://gateway/approvals/<id>/approve --json '{"review_digest": "…"}'
```

`anna.json` is `{"tenant_id", "principal_id", "credential_id", "signing_key"}`. In
code: `MCCClient(url, operator_signer=OperatorRequestSigner(...))`.

- Set `MCC_OPERATOR_CREDENTIALS_CONFIG` and `MCC_AGENT_SIGNATURE_AUDIENCE` on the
  gateway or the egress proxy. Every operator route then needs the header
  `MCC-Operator-Signature`; anything else is `403 OPERATOR_SIGNATURE_REQUIRED`.
- **Refuses to start** if a shared operator key is set as well, if an operator
  shares an id, key or principal with an agent, or if the registry is empty or
  contains a bearer key.
- An agent's signature is not an operator's, whatever header carries it: the two
  statements have different types.
- Audit records of approvals, denials, invalidations and credential revocations
  carry `operator`.
- Revoking an operator works like revoking an agent: same route, script and list.
- All pilot composes work this way. The operator's key is in the operator's
  container or directory only. `tests/test_compose_identities.py` fails the build
  for a compose that accepts a bearer key or a shared operator key.

**Not covered:** one operator is enough to approve; there is no second pair of
eyes. Revoking a mandate and changing the trust set are signed but leave no
audit record, as before.

## Provisioning, rotation and revocation

```bash
# provision: prints the raw key ONCE; the registry keeps only its hash
python scripts/generate_agent_credential.py --config secrets/agents.json \
    --tenant-id pilot --principal-id agent/payments-bot
# rotate: provision a second credential for the same principal, deploy it, then
python scripts/generate_agent_credential.py --config secrets/agents.json --revoke <old credential_id>
```

- **Multiple active keys.** A principal may hold several active credentials,
  so rotation needs no downtime.
- **When changes take effect.** The registry file is read at startup, so a new
  credential needs a restart. A revocation does not; see the next section.
- **Same key on every agent route.** A registered credential also works on the
  read-only routes of its own tenant (`/mandates/verify`, approval status,
  `gateway/app.py` `/verify`), on `/evaluate` **for its own principal only**,
  on the consensus routes (F1: identity routes) and on the VoltAgent
  evaluator quorum (which must be given the same registry). An agent needs
  one key.
- **Ambiguity refuses to start.** A mount's shared key that is also a
  registered credential is refused (`AgentCredentialConfigError`): one secret
  must not mean both "any agent of this tenant" and "this agent".

## Signed registry bundles (F2, 2027-01-01)

Until now the agent and operator registries were plain files. Whoever could
write the file could register an agent, un-revoke a credential, rebind a key to
another principal or put back an older copy, and every service loaded it, in
enforcement mode too (`tests/test_registry_bundle.py::test_baseline_*`).

The registry can now be wrapped in a bundle signed with the operator's
**provisioning key** (Ed25519). The private key stays with the operator; each
service holds only the public key.

```bash
# once, on the operator's machine
python scripts/sign_registry_bundle.py keygen --private provisioning.pem --public provisioning.pub
# after every registry change (generate_agent_credential.py edits the plain file)
python scripts/sign_registry_bundle.py sign --kind agents --version 8 \
    --private provisioning.pem --registry secrets/agents.json --out deploy/agents.bundle.json
```

The service reads the bundle from `MCC_AGENT_CREDENTIALS_CONFIG` /
`MCC_OPERATOR_CREDENTIALS_CONFIG`, as before.

| Setting | Meaning |
|---|---|
| `MCC_REGISTRY_BUNDLE_PUBLIC_KEY` | file with the base64 raw Ed25519 public key of the provisioning key. Set → every registry must be a valid bundle |
| `MCC_REGISTRY_VERSION_BACKEND` | `redis` (shared high-water mark, uses `MCC_REDIS_URL`) or `memory` (tests / reference mode) |

- **Refused at startup** (`RegistryBundleError`): a bad or missing signature,
  any change after signing, a bundle signed by another key, an agents bundle
  given as the operators registry (or back), unknown fields, a version or
  `issued_at` that is not a positive integer.
- **Rollback.** Each service records the highest `version` it has loaded, per
  registry kind and provisioning key, in Redis. An older bundle is refused on
  every service sharing that Redis; the same version loads again (restarts,
  replicas). A bundle that fails any other check does not move the mark. If
  the mark cannot be read or written, the service does not start.
- **Enforcement mode** requires both: a plain registry refuses to start, and
  so does `MCC_REGISTRY_VERSION_BACKEND=memory`.
- **Reference mode** still accepts a plain registry when no key is set. A
  bundle without the key is refused, never unwrapped unverified.

**Not covered.** The check runs when a service loads its registry, at
startup. Revoking a credential on running services is still done by the shared
revocation list (next section); a new bundle only takes effect at the next
restart. If Redis loses the high-water mark, an older bundle signed with the
same key loads again until a newer one has been loaded. The provisioning key
itself is the trust root: whoever holds it can sign any registry. Two
deployments that share one provisioning key and one Redis share the mark but
can load each other's bundles; give each deployment its own key.

## Revoking without a restart

```bash
# through the gateway
curl -X POST -H "X-Operator-Key: …" https://gateway/agents/credentials/<credential_id>/revoke
# (operators that sign: scripts/signed_request.py --as operator … POST <the same URL>)
# or with the services' own MCC_REVOCATION_BACKEND=redis, MCC_REDIS_URL and
# MCC_REDIS_NAMESPACE / MCC_ENV in the environment; this also marks the file
python scripts/generate_agent_credential.py --config secrets/agents.json --revoke <credential_id>
```

Every service asks the shared list on **every** request from a registered agent
and caches nothing. A request that arrives after the revocation is refused
(`403 AGENT_CREDENTIAL_REVOKED`) on every gateway, egress proxy, `main.py`,
Pilot Execution API and VoltAgent evaluator quorum that uses the same Redis namespace.

- **The list cannot be read:** agents are refused, `503 AGENT_REVOCATION_UNAVAILABLE`.
  With `MCC_REVOCATION_BACKEND=redis` these services therefore need Redis for
  every agent request, also for read-only ones.
- **In-memory backend** (default outside enforcement): the revocation covers one
  process until it restarts. The gateway answers `"shared": false`.
- **Enforcement** requires `MCC_REVOCATION_BACKEND=redis` in every service with an
  agent registry, now including `main.py` and the egress proxy.
- **Always mark the credential revoked in the file too.** The list is lost if
  Redis loses its data. The script does both, the gateway route does not.
- There is no undo. Provision a new credential.
- `credential_id` must be unique across services sharing a namespace; revoking an
  id revokes it on all of them.

**Re-checked at dispatch (2027-01-01).** On the gateway (mandate, approval and
consensus routes), the egress proxy and the Pilot Execution API, the decision token names the agent's
`credential_id` (signed claim), and the coordinator asks the same list again
immediately before it commits dispatch ownership. A credential revoked while
its request is already being processed is refused there: `BLOCKED`
(`AGENT_CREDENTIAL_REVOKED`, or `AGENT_REVOCATION_UNAVAILABLE` when the list
cannot be read), reservations released, nothing sent. Before this, such a
request still dispatched (reproduced on `4cd7bdb`;
`tests/test_credential_recheck_at_dispatch.py`; the Pilot Execution API case
was reproduced the same way). `tests/test_service_coordinator_wiring.py` fails
if a service builds its coordinator without this check. `main.py` dispatches nothing
itself, so it has no such check; a token it released is checked where it is
executed.

**Not covered:** a request past dispatch ownership is not cancelled; it
completes or goes UNKNOWN and is reconciled. An approval or mandate stays valid
for the agent's other credentials (revoke the mandate as well if needed). A replicated Redis can answer from before the
revocation until the replica catches up.

## Migration

1. For every agent that executes mandates or requests or executes approvals,
   provision a credential with its `principal_id` equal to the `actor` it uses
   and to the `subject` its mandates are issued to.
2. Give each agent its own key, sent as `X-API-Key` exactly as before. No
   client code changes: the SDK, the VoltAgent TS client and the pilot client
   already send that header.
3. Point the gateway at the registry (`MCC_AGENT_CREDENTIALS_CONFIG`).
4. **Operators approve; agents execute.** Operator tooling holds only the
   operator credential and only approves. The escalating agent executes its
   own approved operation with its own credential. An operator never holds or
   presents an agent credential (see *Credential distribution*).
5. `MCC_AGENT_IDENTITY_MODE=legacy-shared-key` exists only to keep an
   unmigrated deployment running. It restores the impersonation exposure and
   should be temporary.

## Credential distribution (PR #135 review fix)

**Finding (reproduced on `d8fa730`).** The first version of this PR passed the
whole provisioning map `MCC_AGENT_API_KEYS` (every principal's raw key) to every
agent container. Two composes were affected:
`docker-compose.pilot-voltagent.yml:180` and
`docker-compose.pilot-clinic-voltagent.yml:166`. The demo composes also
committed raw demo keys and gave one container several principals.

- **Static evidence.** In the resolved compose config with synthetic canaries,
  every agent container received all three principals' keys.
- **Dynamic evidence.** A real-HTTP run against `gateway.app` was configured
  from that resolved gateway environment. It ran as a local process, not a live
  container. In it, B read A's key from B's own environment and executed A's
  copied approval: `EXECUTED`, with 1 receipt.

Selecting the right key in application code enforced nothing: a compromised
container reads its whole environment.

**Design.** The provisioning secrets stay inside the trusted provisioning
boundary:

| Element | Holds |
|---|---|
| `agent-credentials-init`: one-shot `python -m gateway.agent_provisioning`, root, `network_mode: none` | The only process that ever sees more than one raw agent key. It writes each agent's credential (mode 0400, owned by that agent's runtime uid) into **that agent's own named volume**. It also writes the registry, SHA-256 hashes (public keys for signing agents) only, for the gateway and quorum. |
| Each agent container (one per principal) | Its own volume, mounted **read-only** at `/run/mcc-agent` (`MCC_AGENT_CREDENTIAL_FILE`). Nothing else: no provisioning map, no other agent's key, no tenant shared key (`MCC_GATEWAY_API_KEY`), no operator key. |
| Gateway and quorum | The registry: hashes or public keys, no agent key. |
| Operator tooling | The operator key only. It approves and hands the single-use mandate back. The **agent executes** its own approved operation. |
| `.env.pilot` | No agent key at all. |
| `.dockerignore` | Keeps `.env*`, `secrets/`, `*.key`, `*.pem` and credential files out of every build context and image. |

**Fail-closed on the agent side** (`gateway.agent_provisioning.load_agent_credential`
and `integrations/voltagent/src/agent-credential.ts`):
- a missing, unreadable or malformed credential file is refused;
- unknown, missing, empty or padded fields are refused;
- a provisioning map in the agent's environment is refused outright, even next
  to a valid file;
- a configured actor that differs from the provisioned principal is refused.

**Persistence and rotation.**
- Credentials are reused across restarts.
- `make pilot-rotate-agent PRINCIPAL=agent/...`, or `--rotate`, replaces one
  principal's key and rewrites the registry.
- The gateway reloads the registry at start.

**Verified in real containers** (`tests/container/test_agent_credential_isolation.py`,
mandatory CI job `agent-credential-isolation`):
- **Isolation.** B's environment, readable filesystem, mounts and image contain
  none of A's credential, the shared or operator key, or the build-context
  canaries.
- **Impersonation.** B, using its own key and A's copied mandate, is refused on
  both execute routes and on `POST /approvals`. Spoofed headers and body
  fields gain nothing. Rejected requests leave no receipt and do not consume
  the approval. Attempts in A's name leave no audit record; attempts in B's own
  name with A's mandate leave an `execution_refused` record naming B.
- **Positive controls.** A then executes using the idempotency key B tried, the
  approval is single-use, B executes its own operation, and the audit chain
  verifies.
- **Negative control.** Reintroducing the leak (mounting A's volume into B)
  makes exactly the isolation tests fail.

### Shipped pilots and demos

| Deployment | Agent containers (one per principal) |
|---|---|
| `docker-compose.pilot-voltagent.yml` (deployable) | `voltagent-agent` (agent/notify-bot), `voltagent-agent-unknown` (agent/unknown). The operator step (`make pilot-approve`) approves in the gateway container; the agent then executes with its own key. |
| `docker-compose.pilot-clinic-voltagent.yml` (deployable) | `clinic-agent` (agent/axflow-clinic) |
| `docker-compose.notify-pilot.yml`, `docker-compose.reference-agent.yml` | `*-agent` (agent/notify-bot), `*-agent-escalate` (agent/unknown). The operator sidecar is approve-only, as before. |
| `docker-compose.voltagent.yml` (CI E2E) | `voltagent-agent`, `voltagent-agent-unknown`, plus the approve-only `voltagent-operator` sidecar. The agent runner no longer performs the operator role and holds no operator key. |

`scripts/compose_agents_e2e.sh` runs these per-principal stacks: it starts the
infrastructure, waits for health, then runs each agent container to
completion, and any failure fails the job.

**Trusted multi-agent test harnesses are a different thing.** The in-process
harnesses under `tests/` (for example `tests/_notify_harness.py` and
`tests/interoperability/harness.py`) and the VoltAgent `testserver` play
several principals inside one trusted test process, using deterministic
per-principal keys. They test the gateway's contract. They are not agent
deployments and never ship as one.

## Threat model and its limits

**In scope: a fully compromised agent container.** Assume an attacker controls
agent B's container: its code, environment and files, its own credential, and
arbitrary requests. Assume B can collude with other compromised agents and copy
mandates or approvals. Then:
- B holds no other principal's credential, so it cannot authenticate as A;
- presenting A's copied mandate or approval with its own key is refused;
- B cannot create an approval in A's name;
- authentication alone grants no authority: B's own operations still pass
  independent authorization (mandate, quorum, approval policy).

Colluding agents can each act only as themselves. They can pool what they are
individually authorized to do; this contract does not reduce that.

**Out of scope: compromise of the trusted side.** None of the above holds if
any of these is compromised:
- the provisioning boundary or the Docker host;
- the gateway process or its host;
- the decision-token signing key, an approval-signing or mandate-issuer key, or
  a consensus evaluator quorum;
- the operator credential, which can approve within the independent authority
  policy.

**Also not prevented:**
- **Theft of an agent's own bearer key**, for agents that do not sign their
  requests. The response is rotation.
- **Tampering with the shared ESCALATE state volume.** Agents can tamper with
  it, which can deny service (delete or alter a hand-off). It grants no
  authority: the mandate is signed for its subject and exact operation. Per-agent
  state volumes are a follow-up.
- **Requests already accepted.** An online revocation (*Revoking without a restart*)
  does not stop a request that was authenticated before it.

See `docs/proposals/FLEET_IDENTITY_HARDENING_PLAN.md` (PROPOSAL; F1 implemented,
see the next section; F2-F7 not implemented) for the follow-up design.

## F1: consensus and `/evaluate` bound to the authenticated agent

**Reproduced on PR #135 head `2761f4f`**, real HTTP (in-process uvicorn
gateway, real loopback notification service, honest evaluators). Agent B,
presenting its OWN registered credential:

| Probe | Result before F1 |
|---|---|
| `POST /evaluate` with `identity = A` | ALLOW + decision token signed for A |
| `/consensus/challenge` + `/consensus/verify` + `/consensus/execute` as A | challenge for A, verify ALLOW, **EXECUTED, receipt +1** |
| REAL VoltAgent evaluator quorum `/vote` for actor A, then execute | 3 ALLOW votes for A, **EXECUTED, receipt +1** |
| A's own challenge + A's honest votes, executed by B | **EXECUTED** (A's challenge burned) |
| the shared tenant key on `/consensus/challenge` | 200 |

After F1 every probe is refused (403 / BLOCKED), receipts +0, and A's own
control executes. Script: the reproduction lives in the PR description;
regression tests: `tests/test_f1_consensus_identity_http.py`.

**Contract** (strict, the default; breaking for consensus clients):

- **Consensus routes are identity routes.** `/consensus/challenge`,
  `/consensus/verify` and `/consensus/execute` require a registered, active
  per-agent credential of the mount's tenant whose principal equals `actor`
  (`AGENT_PRINCIPAL_MISMATCH` otherwise). The shared tenant key is refused
  (403 `AGENT_IDENTITY_REQUIRED`); revoked / other-tenant credentials 403,
  unknown 401. Library callers pass `agent=` (an omitted agent is refused).
- **Challenges are bound to the authenticated agent.** A gateway-issued
  challenge records the server-resolved `tenant_id` and the authenticated
  `principal_id` (both returned to the client). `/consensus/execute` refuses a
  challenge issued to another principal or tenant
  (`CHALLENGE_PRINCIPAL_MISMATCH` / `CHALLENGE_TENANT_MISMATCH`) before it is
  consumed. The coordinator re-checks the tenant when it consumes the
  challenge; a tenant-scoped challenge is never consumable by an unscoped
  consumer.
- **Votes are bound to the tenant.** Every counted vote must carry a signed
  `tenant_id` equal to the server-resolved tenant (checked by the service
  before the token and again by the coordinator). The vote's signed `actor`
  claim is its principal binding: the gateway accepts a request only when
  `actor` is the authenticated principal, so a counted vote's `actor` is
  always that principal. *No separate `principal_id` vote claim was added: it
  would duplicate `actor` byte for byte.*
- **`/evaluate` binds identity.** A registered agent credential may evaluate
  only as itself (`identity` and `actor_id` must be its principal), in every
  mode. In strict mode the shared tenant key may not evaluate as a
  **registered** agent (any status); identities that are not registered
  agents (a service's own policy identity, the MVP interceptor's callers) are
  unchanged — the shared key is a tenant **service** credential that is never
  provisioned into agent containers (enforced by the PR #135 isolation
  test). `/evaluate` mints a signed token but no gateway execute route
  accepts one.
  *Superseded by F1b (below): the shared key now obtains no `/evaluate`
  decision for any identity in strict mode.*
- **The evaluator quorum votes only for the agent that asked.** `/vote`
  requires a registered per-agent credential (its own shared key only in
  explicit `legacy-shared-key` mode); `actor` must be that principal; the
  quorum forwards that same credential to `/evaluate` (for a signing agent, the
  request it signed for the gateway; see *Signed requests*), so the gateway
  authenticates the principal the votes are for; every vote carries the
  tenant. Evaluators that sign votes themselves (reference
  `ConsensusAuthorizer`, pilot driver) take the tenant and principal from the
  gateway-issued challenge and refuse a challenge not bound to the decision's
  actor.
- **Order.** Every identity refusal happens before any decision token,
  challenge consumption, idempotency reservation, velocity reservation, audit
  record or actuator call (tested: audit entry count, challenge state, a
  legitimate retry with the same idempotency key).
- **Preserved.** Distinct-evaluator counting, duplicate / forged / expired /
  mismatched vote rejection, veto, threshold, challenge single-use, gate
  nonce replay protection.

**Honest-quorum assumption.** F1 binds votes to a tenant and to the request's
authenticated principal. It does not make a dishonest or compromised
evaluator quorum safe: N colluding evaluator keys can still sign anything for
any principal. A quorum that signs without authenticating the requester (as
the harness evaluators in tests do) is outside this contract.

**Legacy mode.** `MCC_AGENT_IDENTITY_MODE=legacy-shared-key` (server-side,
explicit) restores caller-asserted `actor` on the consensus routes and lets
the shared key evaluate as any identity. It gives NO protection against
within-tenant impersonation. Registered credentials stay bound in every mode,
and the tenant binding of votes and challenges applies in every mode.

## F1b: runtime identity binding beyond the gateway

**Reproduced on PR #136 head `0315574`** (stacked on PR #135 head `2761f4f`;
`main` at `1f0bd3a`), real HTTP (uvicorn on loopback, real upstream sinks):

| # | Surface | Probe | Result before F1b |
|---|---|---|---|
| 1a | `gateway/app.py` `POST /evaluate` | shared tenant key, `identity = agent/payments-bot` (not a registered agent) | 200 ALLOW + token `sub = agent/payments-bot` |
| 1b | same | shared key, `identity = svc/billing` | 200 (any caller-selected service identity) |
| 2b | egress proxy `POST /v1/http/execute` | the one service key, body `actor = agent/egress` (the mandate holder) | 200 ALLOW, **EXECUTED, upstream +1** |
| 2x | egress proxy, approvals | `agent/x` (no mandate) re-presents `agent/intern`'s approved `approval_id` | **EXECUTED, upstream +1**; intern's own execution then refused |
| 3a | MVP interceptor | NO credential, `X-MCC-Identity: agent/payments-bot` | forwarded, **upstream +1** (interceptor evaluated with its own service key) |
| 4a | `main.py` `POST /evaluate` | `session_id = alice` | token `sub = agent/alice` (caller-chosen) |
| 4c | same | B reuses A's `idempotency_key` | B received **A's cached signed token** (same `jti`) |
| 5a | Pilot Execution API `POST /v1/proposals` | B's key, `actor = agent/a` | 200 PROPOSED |
| 5c | `POST /v1/operations/{id}/execute` | B executes A's stored operation by id | **EXECUTED, ledger 0 → 1** |
| 5d | `GET /v1/operations/{id}` | B reads A's operation | 200 EXECUTED |

After F1b every probe is refused before any side effect (403 / 401 / 404
`NOT_FOUND`), upstream / ledger +0, and the legitimate principal's own
operation then executes with the **same** idempotency key / operation id.
Regression suite: `tests/test_f1b_runtime_identity_http.py`.

**Decisions (AX).**

1. In strict mode the shared tenant/service key obtains **no** decision on an
   authority-issuing `/evaluate` route, for **any** identity — registered or
   not. The F1 exception for unregistered identities is closed. Services
   authenticate as individually registered principals; there is no
   caller-selected service identity.
2. A consensus vote's signed `actor` remains the canonical principal claim,
   because `actor == authenticated principal_id` is enforced before any vote
   is requested, counted or consumed, and every counted vote carries a signed
   `tenant_id` (F1). Invariant: **vote.actor == the request's authenticated
   principal ∧ vote.tenant_id == the server-resolved tenant**. Tested in
   `tests/test_f1_consensus_identity_http.py` (B's own key as A on `/vote`,
   `/consensus/*`; votes for another / no tenant not counted).
3. F1b does **not** close the fleet-hardening roadmap
   (`docs/proposals/FLEET_IDENTITY_HARDENING_PLAN.md`): request signatures /
   proof of possession, bounded revocation propagation, atomic shared
   enforcement state and the 3,000-principal validation remain open.

**Contract** (strict, the default; `MCC_AGENT_IDENTITY_MODE`).

- **Identity comes from the credential only.** Tenant and principal are
  resolved server-side from the presented key via the hash-only registry
  (`MCC_AGENT_CREDENTIALS_CONFIG`; `mcc_core.agent_identity`, re-exported by
  `gateway.agent_identity`). `actor`, `identity`, `session_id`,
  `X-MCC-Identity` and any other header or body field are claims that must
  **equal** the principal; they are never proof. Identity body fields the
  schemas do not define (`principal_id`, …) are rejected (422).
- **Shared / service keys assert no actor** on any authority-issuing or
  executing route: gateway `/evaluate`, `main.py` `/evaluate` and
  `/evaluate/challenge`, egress `/v1/http/execute`, Pilot Execution API
  `/v1/proposals`, `/v1/operations/{id}/execute` and `GET
  /v1/operations/{id}`. Read-only audit verification (`/verify`) still accepts
  the shared key.
- **Unknown → 401; revoked / other-tenant → 403**; a registered credential
  of another tenant never matches, even under the same principal name.
- **Missing or unusable identity configuration fails closed.** A set but
  malformed registry refuses to start (every runtime).
  `main.py` refuses to start if one principal is registered in two tenants
  (its tenant is derived from the credential).
- **Per runtime.**
  - *Gateway `/evaluate`*: `evaluate_identity_error` — an agent key evaluates
    only as itself (`identity` and `actor_id`), the shared key is refused.
  - *MVP interceptor*: removed. It bound the caller's identity but not the
    destination host, method or query. Use the egress proxy.
  - *Egress proxy*: `X-API-Key` must be a registered credential of the
    proxy's tenant (`MCC_EGRESS_TENANT_ID`, default `governed-agent-demo`, which
    enforcement mode refuses);
    `actor` must equal the principal.
  - *`main.py`*: tenant and principal from the credential;
    `agent/<session_id>` must equal the principal (the token subject IS the
    principal); the idempotency cache is keyed by tenant **and** actor, so a
    key never returns another principal's token. The cached answer is also
    bound to the action, resource and args: the same key with a different
    operation is a DENY (`IDEMPOTENCY_KEY_CONFLICT`).
  - *Pilot Execution API*: a proposal's `actor` must equal the principal; the
    stored operation records its `principal_id`; registering an existing
    operation id as another principal is `BINDING_CONFLICT` (in-memory and
    Redis, atomically in the Lua script); execute and status for another
    principal's operation are indistinguishable from an absent one
    (`NOT_FOUND`): nothing is consumed, reserved or disclosed. The decision
    token's subject and actor are the principal (authority policy is still
    evaluated per tenant).
- **Approvals are bound to the actor they were requested for.**
  `ApprovalService.consume(actor_id=)` refuses another actor
  (`ACTOR_MISMATCH`) without consuming the approval; the coordinator passes
  the token's `actor_id`. Reproduced gap on `0315574`: an egress approval
  granted for `agent/intern` was executed by `agent/x`.
- **Order.** Every refusal happens before any decision token, approval or
  challenge consumption, idempotency or velocity reservation, proposal
  record, audit record or actuator call (tested: audit line counts, sink /
  ledger / executor counts, a legitimate retry with the same key).
- **Preserved.** Exact-operation binding, R1–R4, audit-before-actuation,
  single-use approvals and challenges, nonce replay protection,
  UNKNOWN/reconciliation semantics of the Pilot Execution API.

**Legacy mode** (`legacy-shared-key`, explicit, server-side) restores the
pre-F1b behaviour on these runtimes (shared key, caller-asserted actor /
session / `X-MCC-Identity`). It gives NO within-tenant protection. Registered
credentials stay bound to their own principal in every mode.

## Trust boundaries

- **HTTP.** The only source of identity is the registry lookup of `X-API-Key`.
  The resulting `AuthenticatedAgent` is passed **explicitly** to
  `GovernanceService.execute_with_mandate` / `execute_with_approval` /
  `create_approval` (`agent=`).
- **Direct library callers** (`GovernanceService` used in-process) are
  outside the HTTP boundary.
  - **Strict mode** (default, or `MCC_AGENT_IDENTITY_MODE`): an **omitted**
    `agent` is refused (`AGENT_IDENTITY_REQUIRED`); it never falls back to
    trusting `actor`. Anything that is not an `AuthenticatedAgent` is refused
    (`AGENT_IDENTITY_INVALID`).
  - **A caller that constructs an `AuthenticatedAgent`** is asserting that it
    authenticated that agent itself. The library cannot verify that. Embed the
    service only behind your own authentication.

## Route coverage matrix

| Entry point | Consumes a signed mandate? | Per-agent identity enforced | Notes |
|---|---|---|---|
| `POST /mandates/execute` | yes (standing or approval-minted) | **yes**: route + service | principal = actor = signed subject |
| `POST /approvals/{id}/execute` | yes (approval-minted) | **yes**: route + service (delegates to the mandate path) | single-use unchanged |
| `POST /approvals` (create) | no, but mints authority for `actor` | **yes**: actor must be the principal | refused before any record |
| `POST /approvals/{id}/approve`, `/deny`, `/invalidate` | no | operator key (unchanged) | approval mandate is minted for the record's actor, now always the creating principal |
| `POST /mandates/verify`, `GET /approvals/{id}` | no (read-only, no token) | no: shared or registered tenant key | informational |
| `POST /consensus/challenge`, `/consensus/verify`, `/consensus/execute` | no: authority is the N-of-M evaluator quorum, signed over `actor` + `tenant_id` | **yes (F1)**: route + service; challenge bound to tenant + principal; votes bound to tenant | before F1: verified impersonation (B with its own key EXECUTED as A). Refused before token / challenge consumption / reservation / audit |
| `GovernanceService.execute_with_delegation` (no HTTP route) | no: an owner-signed delegation | **no** (library only) | delegation subject compared with a caller-supplied actor; library trust boundary applies |
| `gateway/app.py` `POST /evaluate` | no: unsigned config mandates (`AuthorityModel`); returns a signed decision token for `identity` | **yes (F1 + F1b)**: an agent key evaluates only as itself; the shared key obtains no decision for ANY identity (strict) | before F1b: the shared key evaluated any *unregistered* identity |
| `gateway/app.py` `GET /verify` | no (read-only) | no: shared or registered tenant key | informational |
| VoltAgent evaluator quorum `POST /vote` | no: signs votes over the gateway's authoritative payload | **yes (F1)**: registered credential, actor = principal, credential forwarded to `/evaluate`, votes carry the tenant | quorum shared key only in explicit legacy mode |
| `main.py` `/evaluate`, `/evaluate/challenge` (separate runtime) | no | **yes (F1b)**: tenant + principal from the credential; `agent/<session_id>` must be the principal; idempotency cache keyed by actor | shared key refused (strict). Its embedded coordinator is tenant-bound since 2027-01-01: challenges issued to (tenant, principal), votes must carry `tenant_id` |
| egress proxy `POST /v1/http/execute` (separate service) | no: config `AuthorityModel` + optional consensus | **yes (F1b)**: per-agent credential of the proxy's tenant; `actor` must be the principal; approvals bound to their actor | service key refused (strict). Its coordinator is tenant-bound since 2027-01-01 (votes must carry the proxy's `tenant_id`, returned with the challenge) |
| Pilot Execution API `POST /v1/proposals`, `/v1/operations/{id}/execute`, `GET /v1/operations/{id}` | no: config `AuthorityModel` | **yes (F1b)**: actor = principal; operation bound to its principal (others: `NOT_FOUND`) | tenant keys (`MCC_PROPOSAL_TENANTS`) only in explicit legacy mode. The MCP adapter forwards the caller's credential to these routes |

**No alternate route consumes a signed mandate**, so none bypasses this
contract for the V05 copied-mandate attack. **F1 closes the verified
consensus-path impersonation on the gateway** (and binds `/evaluate` and the
quorum); **F1b binds the separately deployed runtimes** listed above.
Remaining library-only surfaces (`execute_with_delegation`, direct
`GovernanceService` callers) rely on the library trust boundary. Not
covered by F1b: `server/app.py` (deprecated, issues no tokens) and the
unexposed `reconcile_proposal_operation`.

## Test and demo migrations

The original red-team corpus is unchanged. Existing tests and demos were
migrated to **explicit per-agent credentials**; no assertion was removed or
weakened.

- **HTTP fixtures:** the key each test client already sent becomes that
  agent's registered credential, and the mount's shared tenant key becomes a
  separate unused value (`tests/_agent_credentials.py`).
- **Substitution tests reach their intended check.** Where a test substitutes
  another actor (`agent/ATTACKER`, `agent/intern`, `agent/an-impostor`,
  `agent/other-unknown`), that actor now holds **its own** credential. The
  test therefore still reaches the signed-subject / approval binding it
  targets, instead of stopping early at the new principal check. A scratch
  probe confirmed that no pre-existing test passes merely because the
  identity layer rejected it.
- **Direct library callers** pass the trusted `agent=` they authenticated
  themselves. This covers tests, `benchmarks/workload.py`,
  `examples/gpt6_astra_reference/pipeline.py`, the Redis smoke scripts and
  the assurance negative-control harness, all under the library trust
  boundary above.
- **In-process demos** that boot `gateway.app` (`examples/governance_http_demo.py`,
  the Control Room runtime in `tools/control-room/backend/runtime.py`) write a
  hash-only registry for their demo agent and send that agent's own key on
  the identity routes.
- **Out-of-process harnesses** (`tests/interoperability/harness.py`,
  `assurance/sut/harness.py`, `tests/_notify_harness.py`, the reference
  localstack, the VoltAgent `testserver.py`) register a deterministic
  per-principal key: `<shared key>::agent::<principal>`.
- **Cases with no stronger migration:**
  - `tests/test_pilot_client.py::test_request_approval_creates_pending` mounts
    the approval routes on a fresh app with an explicit credential, because
    the module-level `gateway.app` has no registry in the test environment.
  - `tests/test_v05_mandate_tenant_binding_http.py::test_request_fields_cannot_supply_the_tenant`
    intentionally asserts that another tenant's key is refused at
    authentication (401).
- **Changed by the credential-distribution fix** (the behaviour under test was
  the flaw itself):
  - **`tests/test_voltagent_operator_cli_idempotency.py`.** It asserted that the
    operator EXECUTES the approved operation, which meant using the agent's
    credential. The operator now only approves, so the execution assertions
    moved to the agent (`integrations/voltagent/tests/agent-credential.test.ts`).
    Its Round 26/27 checks are kept: reuse of `correlationId` as the idempotency
    key, and fail-closed handling of a missing, blank or non-string
    `correlationId` before any gateway call. The operator-side fail-closed
    assertions are unchanged.
  - **`tests/test_agent_operator_credential_separation.py`.** Its positive
    control required each agent to still hold the shared tenant key. It now
    also accepts the agent's own credential file, and only if that file is
    delivered on a read-only volume mounted at its directory.
  - **`TestNotifyPilotAgentScriptStillWorksEndToEnd`.** The scenario matrix now
    runs as two processes, one per principal, each with only its own credential
    file. Both must pass.

### F1 migration record (consensus, `/evaluate`, quorum)

No assertion was removed or weakened. Every consensus client now presents the
**actor's own** credential, and every vote producer signs the tenant.

- **Shared-key clients moved to the actor's key** (otherwise their negatives
  would have stopped at the new identity refusal): the interoperability
  harness (`_client(base, principal)`, all 5 adapters × 7 scenarios), the
  assurance consensus helpers (`sut.agent_key(actor)`), `test_integration_contract`,
  `test_governed_executor_pilot`, `test_reference_governed_agent`,
  `test_pilot_deployment`, `test_voltagent_quorum` (`stack.agent(actor)`),
  `test_axflow_clinic_pilot`, the compliance stack and its **replay probe**
  (`mcc_compliance/runner.py`: the replay is now attempted by the same agent;
  with the shared key it would have been "blocked" by identity, vacuously),
  the reference-agent CLI's self-contained mode, the Control Room, the
  VoltAgent TS integration tests.
- **Vote producers sign `tenant_id`:** test fixtures (`votes_for`, `_votes`,
  `hz.votes`, `gw.votes`, `sut.gateway_*votes`), `ConsensusAuthorizer` and the
  pilot driver (from the challenge, refusing a challenge not bound to the
  decision's actor), the compliance stack, the Control Room, the quorum.
- **Evaluate-as-another-agent fixed in tests:** two tests evaluated a second
  principal's decision through the first principal's client
  (`test_reference_governed_agent` mandate-substitution case,
  `test_authority_principal_separation_adversarial_notify` case D). They now
  evaluate with that principal's own client; the assertion (the substituted
  mandate is refused at execution) is unchanged.
- **Library callers** of `verify_consensus` / `execute_with_consensus` pass
  the trusted `agent=` (`test_governance_service_attestation`,
  `test_trusted_time_round4`), so they still reach the attestation and
  trusted-time checks they target.
- **Quorums in tests** receive the gateway's hash-only registry
  (`NotifyPilotHarness.agent_registry_path`, `testserver.py`).
- **Gateway harnesses** reuse the gateway's own `/evaluate` binding
  (`evaluate_caller_dep` + `enforce_evaluate_identity`): `_notify_harness`,
  the interop gateway process, the reference localstack, `testserver.py`.
- **New negatives** added next to existing ones (each with a positive
  control on the same challenge): votes for another tenant / no tenant in
  `test_challenge_http`, `test_consensus_enforcement_http`; the full matrix in
  `tests/test_f1_consensus_identity_http.py`.
- **`deploy/pilot`** (Docker pilot runbook): `generate_pilot_config.py` now
  provisions `agent/payments-bot`'s own credential; the gateway gets
  `MCC_AGENT_CREDENTIALS_CONFIG`; RUNBOOK §5 and the driver use that key. This
  also repairs §5b, which since V05 part 2 used the shared key on `POST
  /approvals` for another actor.


### F1b migration record (runtimes, `/evaluate` shared key)

No assertion of the original red-team corpus was changed. Existing
assertions were kept; where AX's decision 1 deliberately reverses an F1
behaviour, the test now asserts the new behaviour and says so in a comment.

- **Reversed by decision 1 (shared key on `/evaluate`):**
  `test_f1_consensus_identity_http.py` — `test_shared_key_evaluates_only_non_agent_identities`
  (asserted 200 for `svc/billing`) is now
  `test_shared_key_evaluates_no_identity_in_strict_mode` (403), and the unit
  `test_evaluate_identity_error_is_total` expects a refusal for an
  unregistered identity (and for a broken registry, which is no longer
  consulted).
- **Clients that evaluated several identities with one shared key** now use
  each identity's own key: the module-level apps in tests get a hash-only
  registry from `tests/conftest.py` (`demo-key::agent::<principal>`,
  `module_key`), used by `test_gateway`, `test_mcc_client_sdk`,
  `mcc_sdk/test_integration`, `test_pilot_client`, R2/R3 `main.py` and
  `gateway.app` cases; `tests/pilot` (reference pilot) gained
  `PilotConfig.agent_keys` (`{identity: key}`, `MCC_PILOT_AGENT_KEYS_FILE`,
  `--agent-keys-file`; an identity without a key fails closed, never the
  shared key; excluded from evidence and the fingerprint); the Control Room
  registers `agent/ops-bot`; `deploy/pilot` provisions `agent/nobody` and
  `agent/ops-bot` and the runbook / driver use their keys; the interop and
  assurance harnesses register `agent/payments-bot`.
- **Egress callers** present the actor's own key: `tests/_egress_harness.py`
  (`key_for(actor)`, registry written for `EGRESS_TEST_PRINCIPALS`), the
  assurance actuator (`actuator_agent_key`, `sut.actuator_key()`, registry
  via `MCC_ASSURANCE_AGENT_CREDENTIALS`), the egress demos
  (`enforced_egress_agent`, `python_sdk_quickstart`), `deploy/pilot`'s
  reference egress agent (own credential file; adds an impersonation check)
  and `docker-compose.pilot.yml` (provisioning init container; one container
  per principal: `mcc-agent` = agent/crm, `mcc-agent-escalate` =
  agent/intern).
- **`main.py` callers** use `session_id` = the principal's name
  (`MAIN_SESSION`, `module_headers`); `test_mcc_core`'s cache-expiry test
  reads the actor-keyed cache entry. The root `docker-compose.yml` and
  `scripts/smoke_test.sh` take an agent registry / the agent's own key.
- **Pilot Execution API / proposals**: fixtures register one principal per
  former tenant key (`tenant_key_registry`); the conformance harness and
  cross-adapter parity use the registered actor; the Redis registry fake
  implements the owner comparison of the Lua script; the example apps
  (`examples/external_pilot`, `examples/pilot_execution_api`,
  `examples/universal_execution_proof`) accept `agent_credentials` /
  `identity_mode`.
- **Mutation catalogue** (`mutation/defects.py`): `api-key-check-disabled`
  now targets the per-agent resolution (an unknown key is accepted as an
  authenticated agent); detected by the same assurance test.
