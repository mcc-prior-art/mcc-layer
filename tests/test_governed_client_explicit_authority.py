"""GovernedMCCClient refuses to start without an explicit authority.

Until 2027-01-01 an omitted ``authority`` silently became
``default_demo_authority()`` -- demo mandates that grant, among others,
agent/ops a ``transfer`` up to 5000. A service that forgot the argument
would have authorized with them. Now the constructor fails closed; demos
and tests pass the demo authority explicitly.
"""
from __future__ import annotations

import pytest

from mcc_core.governed_client import GovernedMCCClient, default_demo_authority


class _Executor:
    def __init__(self):
        self.calls = []

    async def execute(self, *a, **kw):  # pragma: no cover - must never run
        self.calls.append((a, kw))
        return {"ok": True}


def test_omitted_authority_refuses_to_construct():
    with pytest.raises(ValueError, match="explicit authority"):
        GovernedMCCClient(executor=_Executor())


def test_explicit_none_refuses_to_construct():
    with pytest.raises(ValueError, match="explicit authority"):
        GovernedMCCClient(executor=_Executor(), authority=None)


def test_the_examples_shim_refuses_too():
    from examples.governed_agent.mcc_client import GovernedMCCClient as Shim
    assert Shim is GovernedMCCClient
    with pytest.raises(ValueError):
        Shim(executor=_Executor())


def test_explicit_demo_authority_still_works():
    c = GovernedMCCClient(executor=_Executor(), authority=default_demo_authority())
    decision = c.authority.evaluate(identity="agent/ops", action="transfer_resource", context={"amount": 100})
    assert decision.verdict.value == "ALLOW"


def test_services_pass_their_own_authority():
    """The two production callers never relied on the default."""
    from pathlib import Path
    root = Path(__file__).resolve().parents[1]
    for rel, builder in (("egress_proxy/runtime.py", "build_egress_authority("),
                         ("src/mcc_agent/client.py", "build_pilot_authority(")):
        src = (root / rel).read_text()
        call = src[src.index("GovernedMCCClient("):]
        assert f"authority={builder}" in call[:400], rel
