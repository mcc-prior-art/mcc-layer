# Attack corpus

175 attack cases in 18 vectors against the real enforcement stack
(`GovernanceService` → `DecisionEngine` → `EnforcementCoordinator` →
`ExecutionGate`), in process, with in-memory backends. Only the actuator is a
test double: it records what reaches it. Every case asserts the secure property,
so a passing test is a blocked attack. `attacks/test_controls.py` shows that
honest calls through the same stack execute.

```bash
pytest redteam/ -q && python redteam/make_results.py --check
```

CI runs this in the required `tests` job. `--check` fails if a case gets through
or if fewer than 175 ran.

This is internal testing by an AI model on the author's instruction. It is not
an independent audit, and 175 blocked cases do not show that no other attack
works. Not covered here: Redis backends, the HTTP routes and Docker networks
(they have their own tests), a compromised host, and theft of an agent's own
credential.

## Results

| Code | Blocked | Got through |
|---|---|---|
| `e600349`, original assessment (`01_results.md`) | 134 | 41 |
| `main` at `0b1fe81`, these cases as they are now | 161 | 14 |
| this change | 175 | 0 |

`00_architecture.md` and `01_results.md` are the original assessment and describe
the code of that time.

## What changed in the cases

No case was removed. Changes, and why:

| Case | Change | Reason |
|---|---|---|
| all | the stack runs with strict tenant and agent identity modes; mandates name the tenant; each call carries the authenticated agent | strict is the default of every service. The first runs used the legacy modes, which enforcement refuses |
| v05 `requires_proof_of_possession` | the second agent calls with its own credential | the gateway identifies the caller by credential. Before, the case could not say who was calling |
| v15 `approval_ttl_is_capped` | expects `ApprovalTTLError` instead of a shortened mandate | an excessive lifetime is refused when it is requested, so an operator never approves a lifetime other than the one shown. The default lifetime is still checked against the 24 h bound |
| v11 `egress_executor_verifies_token_signature` | runs the real executor with only the network call replaced, and requires a genuine token to work | the case used to cut one function out of the source, which no longer exists |
| v14 `refuses_to_start_without_configured_signing_key`, v18 `policy_bundle_load_is_pinned` | start `main.py` in a real process | they searched the source text, which proves nothing about behaviour |
| v01 `cannot_evade_bucket`, v03 `forged_mandate`, `tampered_mandate` | `resource_scope=["*"]` instead of `[]` | an empty scope now grants nothing, so the attack would have been stopped before the control it tests |
| v03 `forged_mandate`, `forged_approval_mandate` | the forged mandate names the right tenant and policy | its only defect is then the signature |
| v11, v14 directory lists | `interceptors` removed (v11: `pilot` added) | the directory no longer exists |
