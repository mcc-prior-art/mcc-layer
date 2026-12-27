# One lab change from two approved proposals

Run from the repository root with runtime dependencies installed.

```sh
PYTHONPATH=src:. python -m examples.remediation_pilot
PYTHONPATH=src:. python -m pytest -q tests/test_remediation_pilot.py
```

The fixture reports disabled auditing on a fictional asset. A separate local
issuer owns an ephemeral key and applies a fixed policy. The driver pins the
issuer's public key before requesting decisions. The only effect is toggling
a Python boolean. No external service, vendor format, network or OS settings
are involved.

Read the last three outcomes together. The first signed request passes.
Repeating its token fails the nonce check. A second actor has a different
valid token for the same change. The lab sees the requested state is already
set and makes no second change. This last guard belongs to the mock resource.
The test also checks that a failed audit write prevents the change.

## Limits

The driver supplies synthetic identities. The report digest binds content but
does not establish source authenticity. The issuer shares the local OS account.
The demo runs sequentially, uses in-memory replay state and deletes its
temporary audit log on CLI exit. It does not establish distributed idempotency,
throughput, production enforcement or compatibility with any vendor API.
A live pilot would need authenticated inputs, a separately protected issuer,
durable operation tracking and an approved test environment.
