# Trusted time (T-04)

Every validity window in MCC-Core is checked against a clock: token expiry at
the gate and in the executor, mandate and approval expiry, challenge TTL,
consensus-vote windows, the audit-integrity freshness bound. Whoever controls
that clock can make an expired authorization look valid again (threat T-04,
`docs/security/MCC_CORE_THREAT_MODEL_v1.0.md`).

## What the code does

`mcc_core.trusted_time` gives each service one clock:

| `MCC_TIME_TRUST_BACKEND` | Clock |
|---|---|
| `local` (default outside enforcement) | this process's own clock, unchecked |
| `redis` | Redis `TIME` of the shared Redis (`MCC_REDIS_URL`), validated on every sample |

Each Redis sample is refused (`TimeTrustError`), and the operation that
needed it fails closed, when:

- Redis does not answer within the timeout;
- the round trip takes longer than `MCC_CLOCK_MAX_ROUND_TRIP_SECONDS`
  (default 2), so the answer is stale;
- Redis and this process differ by more than `MCC_CLOCK_MAX_SKEW_SECONDS`
  (default 5);
- Redis goes back in time by more than `MCC_CLOCK_ROLLBACK_TOLERANCE_SECONDS`
  (default 1) against the last sample this process saw.

## Where it is used (2027-01-01)

The gateway, the egress proxy and `main.py` build the clock once from the
environment and pass the same object to every time check they make:
authority evaluation, token issuance, gate, executor token check, approvals,
challenges, coordinator, audit-integrity monitor, signed-request checks.

Before 2027-01-01:

- the egress proxy and `main.py` ignored `MCC_TIME_TRUST_BACKEND` and always
  used their own clock;
- enforcement mode accepted `local`;
- the Redis clock held one async Redis client. Services sample the clock once
  in a startup event loop that then ends (audit-integrity startup pass), and
  every later sample failed with "Event loop is closed": a gateway in
  enforcement with the Redis clock refused every time-checked operation
  after startup. The clock now keeps one client per event loop; the rollback
  check carries over.

`tests/test_trusted_time_services.py` reproduces each of these and pins the
fix; `tests/test_enforcement_startup.py` refuses `local` in all three services.

## Enforcement

`MCC_DEPLOYMENT_MODE=enforcement` refuses `MCC_TIME_TRUST_BACKEND=local` (or
unset) in every service. A misconfigured Redis clock refuses startup; an
unreachable one refuses the operations that need it.

## What this does NOT give

Redis `TIME` is a **shared, validated reference, not authenticated UTC**. It
removes skew between replicas and catches a drifting or rolled-back Redis
within the bounds above. It does not prove the time is right:

- a Redis host whose own clock is wrong, and a process clock wrong by the
  same amount (common mode: one NTP source for both), pass the skew check;
- Redis `TIME` is not signed; protect the Redis transport (`rediss://`) and
  who can reach it;
- each process's clock, used for the skew comparison, comes from the host's
  time service. Authenticated synchronisation of that service (NTS, RFC 8915,
  or an equivalent) is a deployment control, outside this code.

T-04 therefore stays **Partial**: authenticated UTC requires a deployment
with an authenticated time service on every host, documented and monitored,
as set out in the threat model, section 3.
