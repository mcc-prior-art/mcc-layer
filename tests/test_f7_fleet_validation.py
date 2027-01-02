"""F7: the fleet validation harness, CI-sized (docs/FLEET_VALIDATION.md).

Two parts, each with a control that proves it can fail:

* Layer A: every ordered pair of distinct principals through the real identity
  checks; zero accepted. Control: with the checks disabled the same run
  accepts pairs, so the counter is not vacuous.
* Layer B: real ``gateway.app`` processes (3 replicas + 1 other tenant) on one
  real ``redis-server``, enforcement mode; impersonation, copied material,
  replay, races, collusion and the shared payment count, with the external
  recorder as ground truth. Skipped without ``redis-server`` on PATH.
"""

from __future__ import annotations

import asyncio
import random
import shutil
from collections import Counter

import pytest

from benchmarks.fleet_validation import identity_pairs


# ------------------------------------------------------------ layer A ----

def test_every_pair_refused_and_every_principal_accepted_as_itself():
    result = identity_pairs.run(n=120, tenants=4, workers=2, revoked_every=10, seed=3)
    assert result["pairs"] == 120 * 119
    assert result["accepted"] == 0, result["examples_of_accepted"]
    assert result["refused_at_checks"] > 0          # same-tenant pairs reach the checks
    assert result["refused_at_resolve"] > 0         # cross-tenant pairs stop at resolve
    assert result["self_accepted"] == result["self_expected"] == 120 - 12
    assert result["revoked_self_accepted"] == 0
    assert result["passed"]


def test_layer_a_counts_a_check_that_lets_pairs_through(monkeypatch):
    """Non-vacuity: if the identity checks accepted anyone, the run says so."""
    for name in ("agent_identity_error", "evaluate_identity_error", "principal_binding_error"):
        monkeypatch.setattr(identity_pairs, name, lambda *a, **k: None)
    result = identity_pairs.run(n=40, tenants=4, workers=2, revoked_every=10, seed=3)
    assert result["accepted"] > 0
    assert not result["passed"]


# ------------------------------------------------------------ layer B ----

REDIS = shutil.which("redis-server") is not None


@pytest.fixture(scope="module")
def fleet(tmp_path_factory):
    from benchmarks.fleet_validation import fleet as fleet_mod, http_layer
    http_layer.REVOKED.clear()
    config = fleet_mod.write_config(tmp_path_factory.mktemp("f7"), n=80, tenants=4, seed=5)
    running = fleet_mod.Fleet(config, profile="consensus")
    try:
        yield running
    finally:
        running.close()


@pytest.mark.skipif(not REDIS, reason="redis-server binary not found on PATH")
def test_fleet_attacks_actuate_nothing_and_honest_work_executes(fleet):
    from benchmarks.fleet_validation import http_layer
    ledger = http_layer.Ledger()
    asyncio.run(http_layer.consensus_attacks(fleet, ledger, random.Random(5), pairs=15, concurrency=20))
    records = fleet.records()
    rows = ledger.finalize(records)
    seen = Counter(str(r["payload"].get("op")) for r in records)

    # No attack marker reached the external service beyond what its owner did.
    for name, row in rows.items():
        assert row.get("unauthorized_actuations", 0) == 0, (name, row)
        assert row["claimed_executed"] == 0 or name in (
            "consensus_copied_material:owner_after", "challenge_race", "shared_velocity_3_per_minute"), (name, row)
    for name in ("consensus_same_tenant:challenge", "consensus_same_tenant:execute_as_victim",
                 "consensus_cross_tenant:challenge", "consensus_copied_material", "replay_captured_request"):
        assert rows[name]["attempts"] > 0 and rows[name]["refused"] == rows[name]["attempts"], name

    # Positive controls: every owner whose material was copied still executed once.
    owners = rows["consensus_copied_material:owner_after"]
    assert owners["claimed_executed"] == owners["attempts"] > 0
    for k in (2, 5, 20):
        assert rows[f"collusion_k{k}"]["owners_executed_own"] == rows[f"collusion_k{k}"]["group"]

    # One challenge sent to every replica at once: exactly one record each.
    race_ops = ledger.rows["challenge_race"]["ops"]
    assert race_ops and all(seen[op] == 1 for op in race_ops)
    # One actor's payment count (3 per minute) spent from three replicas at once.
    velocity = ledger.rows["shared_velocity_3_per_minute"]
    assert sum(seen[op] for op in velocity["ops"]) == 3


@pytest.mark.skipif(not REDIS, reason="redis-server binary not found on PATH")
def test_fleet_counts_an_unauthorized_actuation(fleet):
    """Non-vacuity of layer B's ground truth: a record carrying an attack marker
    that nobody was entitled to is counted."""
    from benchmarks.fleet_validation import http_layer
    ledger = http_layer.Ledger()
    op = http_layer.marker("planted")
    ledger.attack("planted", op, 200, {"status": "BLOCKED"})
    rows = ledger.finalize([{"action": "notify_endpoint", "payload": {"op": op}}])
    assert rows["planted"]["unauthorized_actuations"] == 1


@pytest.mark.skipif(not REDIS, reason="redis-server binary not found on PATH")
def test_fleet_revocation_stops_every_replica(fleet):
    from benchmarks.fleet_validation import http_layer
    policy_hash = httpx_policy_hash(fleet)
    result = asyncio.run(http_layer.revocation_propagation(fleet, http_layer.Ledger(), random.Random(9),
                                                           policy_hash, victims=4))
    assert result["operator_acks"] == {200: 4}
    assert result["succeeded_before_revocation"] > 0      # they were working
    assert result["started_after_ack"] > 0                # and kept trying
    assert result["accepted_or_recorded_after_ack"] == 0


@pytest.mark.skipif(not REDIS, reason="redis-server binary not found on PATH")
def test_fleet_refuses_an_older_registry_and_fails_closed_without_redis(fleet):
    from benchmarks.fleet_validation import http_layer
    rollback = http_layer.stale_registry_restart(fleet)
    assert rollback["old_version_refused_to_start"]
    outage = asyncio.run(http_layer.redis_outage(fleet, httpx_policy_hash(fleet), random.Random(11)))
    assert outage["claimed_executed"] == 0 and outage["recorded"] == 0
    # Refused as "cannot check now", never as a bad signature.
    assert all(code.startswith("503:") for code in outage["codes"]), outage["codes"]


def httpx_policy_hash(fleet) -> str:
    import httpx
    return httpx.get(fleet.gateways[0].url + "/health", timeout=10).json()["policy_hash"]
