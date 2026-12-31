#!/usr/bin/env bash
# Run on a disposable Linux host with a local Docker-backed OpenShell gateway.
# The loopback and public HTTPS controls use separate disposable sandboxes.
set -euo pipefail
cd "$(dirname "$0")/../.."
pilot=examples/openshell_agent365
tmp=$(mktemp -d)
image="localhost/mcc-openshell:$(basename "$tmp" | tr '[:upper:]' '[:lower:]')"
sandbox="mcc-$(head -c 8 /proc/sys/kernel/random/uuid)"
cleanup() {
  if [[ -f "$tmp/created" ]]; then
    timeout 45s openshell sandbox delete "$sandbox" || echo "Sandbox cleanup failed" >&2
  fi
  rm -rf "$tmp"
  docker image rm "$image" >/dev/null 2>&1 || true
}
trap cleanup EXIT
docker info >/dev/null
openshell --version
openshell status

# Never send the checkout, its git credentials or host environment to Docker.
mkdir "$tmp/build"
cp --parents src/mcc_core/{__init__,agent_identity,authority,core,profiles,signing}.py \
  src/mcc_proposal/{__init__,binding,models,registry,service,transport}.py \
  integrations/mcp/{__init__,backend,protocol,server}.py \
  examples/_demo_server.py "$pilot"/{smoke.py,tls_fixture.py,egress_probe.py,bridge.py,agent365.json} "$tmp/build/"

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
grep -Fxq 'Verified TLS POST /mcp' "$tmp/output"
grep -Fq 'Loopback MCP passed. Proposal recorded. No execution.' "$tmp/output"

# The first sandbox has exited. Only its fixed synthetic receipt is consumed.
PYTHONPATH=src:. python -m examples.openshell_agent365.authority_probe "$tmp/output"
PYTHONPATH=src:. python -m examples.openshell_agent365.authorizer "$tmp/output"

# Keep the second sandbox alive until the host can verify its own event log.
timeout 8m openshell sandbox create --detach --name "$sandbox" --from "$image" \
  --policy "$pilot/enforcement.yaml" -- /bin/sleep 360
touch "$tmp/created"
timeout 3m openshell sandbox exec -n "$sandbox" --no-tty -- \
  /usr/local/bin/python -B -E /opt/mcc/examples/openshell_agent365/egress_probe.py \
  | tee "$tmp/egress"
grep -Fxq 'Client controls complete; require host deny log' "$tmp/egress"
# curl exit 7 alone could just mean a network outage. Require a denial in
# this fresh sandbox for this binary and the exact unlisted destination.
for attempt in {1..10}; do
  timeout 15s openshell logs "$sandbox" --since 5m --source sandbox > "$tmp/events"
  if grep -E 'NET:OPEN .*DENIED /usr/bin/curl(\([0-9]+\))? -> example\.org:443( |$)' "$tmp/events"; then
    timeout 45s openshell sandbox delete "$sandbox"
    rm "$tmp/created"
    echo "OpenShell egress controls passed"
    break
  fi
  echo "Waiting for OpenShell deny event ($attempt/10)"
  sleep 2
done
if [[ -f "$tmp/created" ]]; then
  grep -F 'example.org' "$tmp/events" || true
  echo "No matching network denial" >&2
  exit 1
fi
