#!/usr/bin/env bash
# Run on a disposable Linux host with a local Docker-backed OpenShell gateway.
# The loopback and public HTTPS controls use separate disposable sandboxes.
set -euo pipefail
cd "$(dirname "$0")/../.."
pilot=examples/openshell_agent365
tmp=$(mktemp -d)
image="localhost/mcc-openshell:$(basename "$tmp" | tr '[:upper:]' '[:lower:]')"
cleanup() {
  rm -rf "$tmp"
  docker image rm "$image" >/dev/null 2>&1 || true
}
trap cleanup EXIT
docker info >/dev/null
openshell --version
openshell status

# Never send the checkout, its git credentials or host environment to Docker.
mkdir "$tmp/build"
cp --parents src/mcc_core/{__init__,authority,core,profiles,signing}.py \
  src/mcc_proposal/{__init__,binding,models,registry,service,transport}.py \
  integrations/mcp/{__init__,backend,protocol,server}.py \
  examples/_demo_server.py "$pilot"/{smoke.py,egress_probe.py,bridge.py,agent365.json} "$tmp/build/"

docker build -t "$image" -f - "$tmp/build" <<'DOCKER'
FROM python:3.12-slim-bookworm
RUN apt-get update && apt-get install -y --no-install-recommends curl ca-certificates && rm -rf /var/lib/apt/lists/*
RUN python -m pip install --no-cache-dir mcp==1.29.0 cryptography==51.0.1
COPY . /opt/mcc/
DOCKER

# No provider, public endpoint, persistent key or notification transport.
cat > "$tmp/policy.yaml" <<'POLICY'
version: 1
filesystem_policy:
  include_workdir: true
  read_only: [/usr, /lib, /opt/mcc, /etc, /proc, /dev/urandom]
  read_write: [/tmp, /dev/null]
landlock:
  compatibility: best_effort
network_policies: {}
POLICY

timeout 8m openshell sandbox create --no-keep --from "$image" \
  --policy "$tmp/policy.yaml" -- /usr/local/bin/python -B -E -c '
import asyncio, sys
if not __debug__:
    raise RuntimeError("Smoke assertions must be enabled")
sys.path[:0] = ["/opt/mcc", "/opt/mcc/src"]
from examples.openshell_agent365.smoke import main
asyncio.run(main())
' | tee "$tmp/output"
grep -Fq 'Loopback MCP passed. Proposal recorded. No execution.' "$tmp/output"

# The first sandbox has exited. Only its fixed synthetic receipt is consumed.
PYTHONPATH=src:. python -m examples.openshell_agent365.authority_probe "$tmp/output"

# Separate policy: public HTTPS control only. No MCC data is sent over HTTPS.
timeout 8m openshell sandbox create --no-keep --from "$image" \
  --policy "$pilot/enforcement.yaml" -- /usr/local/bin/python -B -E \
  /opt/mcc/examples/openshell_agent365/egress_probe.py | tee "$tmp/egress"
grep -Fxq 'OpenShell egress controls passed' "$tmp/egress"
