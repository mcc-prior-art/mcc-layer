"""Check the aggregate log invariants. Detailed checks occur while the experiment runs."""

from pathlib import Path
import json, sys

assert __debug__
root = Path(sys.argv[1])


def read(name):
    return [json.loads(s) for s in (root / (name + ".jsonl")).read_text().splitlines()]


def single(rows, key):
    (x,) = [r for r in rows if key in r]
    return x


def check(name, n, w, full):
    rows = read(name)
    starts = [x for x in rows if "ready" in x]
    end = [x for x in rows if "n" in x]
    assert (
        sorted(x["worker"] for x in starts)
        == sorted(x["worker"] for x in end)
        == list(range(w))
    )
    assert sum(x["ready"] for x in starts) == n
    assert sum(x["preflight"] for x in starts) == n // 10
    assert single(rows, "all_ready")["all_ready"] == n
    assert single(rows, "acknowledged")["acknowledged"] == n // 10
    assert single(rows, "global_registry")["global_registry"] == n
    assert single(rows, "total")["counts"] == {
        "live accepted": 9 * n // 10,
        "revoked 403 AGENT_CREDENTIAL_REVOKED": n // 10,
    }
    assert sum(x["n"] for x in end) == n
    for r in end:
        assert r["counts"] == {
            "live accepted": 9 * n // (10 * w),
            "revoked 403 AGENT_CREDENTIAL_REVOKED": n // (10 * w),
        }
        if full:
            assert r["reconciled"] == 9 * n // (10 * w)
    stages = [x for x in rows if "gateways" in x]
    assert [x["gateways"] for x in stages] == [5, 3]
    for r in stages:
        assert r["distinct_keys"] == 20 * w
        assert r["statuses"] == {
            "403": 2 * w * r["gateways"],
            "200": 18 * w * r["gateways"],
        }
    last = single(rows, "verified_chains")
    assert last["verified_chains"] == 5 and last["audit"] == {
        "pre_actuation": 144 * w,
        "actuation_result": 144 * w,
    }
    print(name, "OK")


for name, n, w, mode in [
    ("smoke", 2000, 2, False),
    ("smoke-core", 2000, 2, True),
    ("run", 1000000, 8, False),
    ("core", 1000000, 16, True),
]:
    check(name, n, w, mode)
for name, n in [("smoke-online", 1000), ("online", 1000000)]:
    rows = read(name)
    assert single(rows, "registry")["registry"] == n
    assert single(rows, "preflight_executed")["preflight_executed"] == 500
    assert single(rows, "remaining")["remaining"] == 3
    drop = single(rows, "remaining")
    r = single(rows, "revocations")
    assert (
        r["revocations"] == 100
        and r["immediate_denials"] == 400
        and r["final_denials"] == 300
    )
    assert min(r["control"]) > 0
    end = single(rows, "chains")
    assert (
        500 < drop["executions"] < end["unique_executions"] == 500 + sum(r["control"])
    )
    assert end["chains"] == 5 and end["events"] == {
        "agent_credential_revoked": 100,
        "pre_actuation": end["unique_executions"],
        "actuation_result": end["unique_executions"],
    }
    print(name, "OK")
lookup=read('lookup')
assert len(lookup)==9 and all(len(r['samples_ms'])==11 for r in lookup)
print('lookup OK')
