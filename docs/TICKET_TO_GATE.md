# Two agents, one change

Run from the repository root with the MCC runtime dependencies installed.

```sh
PYTHONPATH=src python -m examples.ticket_to_gate
PYTHONPATH=src python -m pytest -q tests/test_ticket_to_gate.py
```

## 90-second walkthrough

**0–20 seconds** — A customer receives two copies of the same finding. Audit
logging is off on lab-01. The importer consolidates them into one review proposal.
Point to the two rows and the single PROPOSED receipt.

**20–45 seconds** — Can an agent act on that receipt? The first attempt returns
NO_TOKEN. The driver checks the operation ID, recomputes the binding and confines
the report to the fixed lab case. A separate local issuer evaluates each agent
under the lab policy and signs the permitted action. Changing the target after
approval produces PAYLOAD_HASH_MISMATCH.

**45–70 seconds** — The first valid request enables the mock setting. Reusing
the same token fails with NONCE_REJECTED. The second agent has a separate valid
token, but the resource already has the desired state. The lab returns
ALREADY_ENABLED without applying a second change.

**70–90 seconds** — Show ten audit events, one change and a verified audit
chain. Ask which customer-owned change would be most useful to test next.

## Boundaries

Independent synthetic scenario using the Armadin Red example fixture. No vendor
API, verified vendor schema, partnership, real agent login or live action.
The review registry stays PROPOSED. The issuer signs the lab action and report
digest, without attesting to the origin of the ticket or signing its receipt.
Agent labels come from the driver. The two agents run sequentially. State and
nonces are in memory for one invocation. The CLI deletes its temporary audit
directory on exit. No distributed exactly-once guarantee.
