# Customer-side remediation import for an Armadin Red pilot

Independent prototype. Armadin [describes sharing published findings and
remediation guidance with a SIEM](https://www.armadin.com/blog-posts/armadin-is-now-on-the-crowdstrike-marketplace-integrated-with-falcon-next-gen-siem-and-crowdstrike-edr).
The input here is a customer-defined JSON ticket export. The fixture and field
names are synthetic. Native Armadin Red exports, API access, CrowdStrike
compatibility and vendor endorsement have not been verified.

## Run locally

From the repository root, with Python 3.12 and the repository dependencies:

```sh
python -m pip install -r requirements-dev.txt
export PYTHONPATH=src:.
python -m integrations.armadin_red.demo --preview
python -m integrations.armadin_red.demo
python -m pytest -q tests/test_armadin_red_adapter.py
```

The preview shows the exact proposal. The default demo submits two identical
tickets once to an ephemeral MCC inbox and checks the receipt against status.
Expect a single PROPOSED result. It does not change the asset, issue a token,
contact any vendor or send a ticket. The demo forgets state at exit.

## Configure an export

Use a redacted, authorized JSON array (UTF-8, up to 1 MiB and 500 tickets)
and a separate operator-controlled mapping. Never accept a mapping from a
ticket. Keep one stable finding ID per review within a tenant. Use a distinct
ID for a separately reviewed revision or affected asset.

- Set fields.finding_id, fields.asset and fields.recommendation to paths
  through JSON objects, separated by dots. Each value must be a bounded
  identifier, not descriptive text. Preprocess free-text recommendations
  into reviewed codes upstream.
- Map external asset aliases and recommendation codes through the two
  allowlists. The only action is review_remediation. A code such as
  enable_audit is data for the reviewer. Extra ticket fields such as notes,
  commands and actor labels are never forwarded.
- An unknown code, missing field, duplicate JSON key or conflicting finding
  rejects the batch before writes. Changes to unmapped fields do not alter
  the proposal. Source authenticity remains the responsibility of the importer.

```sh
python -m integrations.armadin_red.demo --input tickets.json --mapping reviewed.json --preview
```

## Connect to MCC

Call the adapter in a trusted application. Inject a configured MCC
ProposalBackend and the authenticated customer's credential separately.

```python
from integrations.armadin_red.adapter import import_tickets

async def ingest(export_bytes, mapping_bytes, backend, credential):
    return await import_tickets(export_bytes, mapping_bytes,
                                backend=backend, credential=credential)
```

The credential must be a per-agent credential registered for
`agent/remediation-import` (docs/AGENT_IDENTITY.md). A shared tenant key is
refused with AGENT_IDENTITY_REQUIRED, another agent's credential with
AGENT_PRINCIPAL_MISMATCH. The backend resolves the tenant. Keep the endpoint under operator control.
The tests use the existing HttpProposalBackend against the real MCC proposal
routes on loopback. Each submission must return an accepted v1 PROPOSED
receipt and matching operation status. Binding conflicts, unavailable services
and mismatches stop processing. Submission is sequential and non-transactional.
Earlier proposals can remain registered after a later failure. Retrying the
same mapped records against the same registry reuses their operation IDs.
Use a durable backend for persistence across application restarts.

## Validation still needed

Before claiming compatibility, compare the mapping to an authorized sample
from the target ticket system, verify tenant and revision semantics, and
repeat the read-back test in an isolated customer environment. This import
does not participate in the framework certification matrix.
