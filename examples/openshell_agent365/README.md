# MCC proposal pilot for NVIDIA OpenShell and Microsoft Agent 365

Two independent integration surfaces share a single proposal contract.
OpenShell controls sandbox egress. Agent 365 can register a remote MCP
server. Neither step grants execution authority.

## Reproduce locally

From the repository root in a fresh Python 3.12 environment, run

```sh
python -m pip install -r requirements-dev.txt 'mcp==1.29.0' 'openshell==0.1.14'
export PYTHONPATH=src:.:sdk/python/src
python -m pytest -q tests/test_openshell_agent365.py tests/test_mcp_proposal_adapter.py
python examples/openshell_agent365/check_policy.py
python -m examples.openshell_agent365.smoke
```

The optional SDK dependencies stay outside the core package. Run with
assertions enabled. The smoke starts a loopback-only Streamable HTTP server
with a random header key and an in-memory registry. It checks anonymous
rejection, MCP initialization, discovery against the registration file,
rejection of an unlisted execution tool, submission and matching status.
Expected terminal state is PROPOSED. No message is sent. State disappears
on exit. The adapter uses the existing MCC Phase 1 service and exposes
only a synthetic operation ID. The actor, tenant and notification are fixed.
A shared credential identifies this single pilot principal only.

## Staging checklist (separate environment required)

1. Provision an isolated TLS endpoint with a reviewed service binding and
   host/origin controls. Keep the loopback demo private. Replace the reserved
   hostname in local copies of both templates. Use synthetic data only.
   Configure secrets outside source control. Never pass operator keys.
2. For [OpenShell](https://docs.nvidia.com/openshell/latest/about/overview),
   review openshell.yaml as a network fragment inside a dedicated restrictive
   policy. The caller is /usr/bin/curl. Only POST /mcp is requested.
   Check all other rules for broader grants. The SDK check translates the
   short YAML enum into the pinned private protobuf schema. It cannot check
   runtime enforcement. In a sandbox, verify a valid submission and status
   lookup, then verify a different path, method and unlisted host are denied.
   Record the effective policy version and logs. Network rules alone do
   not distinguish MCP methods inside a POST.
3. For [Agent 365 BYO MCP](https://learn.microsoft.com/en-us/microsoft-agent-365/admin/manage-byo-mcp-server),
   use a test tenant with the Agent 365 service principal and a reachable
   HTTPS endpoint. The registration is a template with no key material.
   After endpoint review, the tenant operator can submit the staging copy
   via `a365 develop-mcp register-external-mcp-server -f agent365.json`.
   Configure the X-API-Key connection separately. Verify admin approval,
   discovery of exactly two tools, matching proposal binding and revocation.
   Capture tenant-side evidence without credentials. Remove the registration,
   revoke the key and tear down the test endpoint afterwards.

No deployment, platform certification, tenant identity mapping or proof of
mandatory mediation is implied. A production path needs verified per-agent
identity, durable state, and independent signed authority through the existing
execution gate with audit before actuation. Direct actuator access must be
excluded separately. This pilot deliberately has no execution tool.

## Disposable enforcement checks

On a disposable Ubuntu runner with Docker, a local OpenShell 0.1.9 gateway
and the Python dependencies above, run `bash examples/openshell_agent365/sandbox-smoke.sh`.
The OpenShell proposal workflow runs the same script. All three stages must pass.

1. The first sandbox runs the original MCP loopback with no external grants.
   It emits one synthetic receipt. An absent, changed or duplicate receipt fails.
2. After sandbox exit the host recomputes the expected binding and exercises
   DecisionEngine and ExecutionGate with ephemeral keys. The issuer and verifier
   share a trusted host process. Only the host selects the allowed fixture.
   A missing token, agent key, expired token, changed payload, different actor
   and replay must fail for their specific reasons. The valid token passes once.
   No actuator runs. Keys and tokens stay outside both sandboxes. Replay state
   is local to this run. This does not test durable replay or audit ordering.
3. A second sandbox uses enforcement.yaml and curl without credentials.
   GET of GitHub's public octocat/Hello-World repository metadata must work
   before and after the negative cases. A different path and OPTIONS require
   named policy denials. An unlisted host requires a refused connection
   and an OpenShell NET:OPEN denial for curl and that destination.
   DNS failures, rate limits, TLS failures and timeouts fail the job.

The second sandbox tests a separate HTTPS policy. The reserved MCP hostname
and POST /mcp staging checklist above still require a controlled TLS fixture.
No Agent 365 tenant, production credentials or external notification is involved.
