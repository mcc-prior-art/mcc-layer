#!/bin/bash
set -euo pipefail
umask 077
test "$(git rev-parse HEAD)" = 5a9a087d5f032620e3d283d4481a165831840815
test -z "${PYTHONOPTIMIZE:-}"
export PYTHONPATH=src:sdk/python/src:.
d=benchmarks/fleet_load/million
out=$(mktemp -d)
echo "Results directory $out"
unset LAB_CYCLE
python -u "$d/million.py" 2000 2 4 >"$out/smoke.jsonl"
LAB_CYCLE=1 python -u "$d/million.py" 2000 2 4 >"$out/smoke-core.jsonl"
python -u "$d/online.py" 1000 >"$out/smoke-online.jsonl"
python -u "$d/million.py" 1000000 8 8 >"$out/run.jsonl"
LAB_CYCLE=1 python -u "$d/million.py" 1000000 16 4 >"$out/core.jsonl"
python -u "$d/online.py" 1000000 >"$out/online.jsonl"
python -u "$d/lookup.py" >"$out/lookup.jsonl"
python "$d/verify.py" "$out"
