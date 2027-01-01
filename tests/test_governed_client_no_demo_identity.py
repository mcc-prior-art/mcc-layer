"""In enforcement mode GovernedMCCClient refuses the demo tenant, audience and
policy hash -- whether left out (the defaults) or passed explicitly.

Until 2027-01-01 an enforcement deployment that left ``tenant_id``,
``audience`` or ``policy_hash`` out signed tokens for
``governed-agent-demo`` / ``mcc-demo-gate`` / ``sha256:mcc-demo-policy-v1``,
and the egress proxy's own default tenant was the demo one. Reference mode
(the examples and tests) is unchanged.
"""
from __future__ import annotations

import pytest

from mcc_core.deployment_mode import EnforcementConfigError
from mcc_core.governed_client import (
    DEMO_AUDIENCE, DEMO_POLICY_HASH, DEMO_TENANT_ID, GovernedMCCClient, default_demo_authority,
)

OWN = dict(policy_hash="sha256:prod-policy", audience="prod-gate", tenant_id="tenant-prod")


def _client(**kw):
    return GovernedMCCClient(executor=None, authority=default_demo_authority(), **kw)


@pytest.fixture
def enforcement(monkeypatch):
    monkeypatch.setenv("MCC_DEPLOYMENT_MODE", "enforcement")


def test_all_defaults_refused_and_each_named(enforcement):
    with pytest.raises(EnforcementConfigError) as e:
        _client()
    msg = str(e.value)
    assert DEMO_POLICY_HASH in msg and DEMO_AUDIENCE in msg and DEMO_TENANT_ID in msg


@pytest.mark.parametrize("name,demo", [
    ("policy_hash", DEMO_POLICY_HASH), ("audience", DEMO_AUDIENCE), ("tenant_id", DEMO_TENANT_ID)])
def test_each_demo_value_alone_is_refused(enforcement, name, demo):
    with pytest.raises(EnforcementConfigError, match=name):
        _client(**{**OWN, name: demo})


@pytest.mark.parametrize("name", ["policy_hash", "audience", "tenant_id"])
def test_each_omitted_value_alone_is_refused(enforcement, name):
    kw = {k: v for k, v in OWN.items() if k != name}
    with pytest.raises(EnforcementConfigError, match=name):
        _client(**kw)


def test_own_identity_constructs_in_enforcement(enforcement):
    c = _client(**OWN)
    assert (c.policy_hash, c.tenant_id) == ("sha256:prod-policy", "tenant-prod")


def test_reference_mode_keeps_the_demo_defaults(monkeypatch):
    monkeypatch.delenv("MCC_DEPLOYMENT_MODE", raising=False)
    c = _client()
    assert (c.policy_hash, c.tenant_id) == (DEMO_POLICY_HASH, DEMO_TENANT_ID)


def test_egress_enforcement_problems_name_the_demo_tenant():
    from egress_proxy.config import EgressSettings
    from egress_proxy.runtime import enforcement_problems
    demo = [p for p in enforcement_problems(EgressSettings(tenant_id=DEMO_TENANT_ID))
            if "MCC_EGRESS_TENANT_ID" in p]
    own = [p for p in enforcement_problems(EgressSettings(tenant_id="tenant-prod"))
           if "MCC_EGRESS_TENANT_ID" in p]
    assert demo and not own
