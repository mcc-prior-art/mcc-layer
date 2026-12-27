"""Offline checks for the evidence required by the live OpenShell workflow."""

import asyncio
import json
import subprocess

import pytest

from examples.openshell_agent365.authority_probe import PREFIX, expected_receipt, probe
from examples.openshell_agent365.egress_probe import check

RECORD = PREFIX + json.dumps(expected_receipt(), sort_keys=True)


def test_gate_matrix():
    asyncio.run(probe(RECORD))


@pytest.mark.parametrize("output", ["", RECORD + "\n" + RECORD,
                                    RECORD.replace("demo-001", "demo-002"),
                                    RECORD.replace("sha256:", "changed:")])
def test_reject_bad_receipt(output):
    with pytest.raises(ValueError):
        asyncio.run(probe(output))


def response(codes, body=None, rc=0):
    return subprocess.CompletedProcess(["curl"], rc, stdout=json.dumps(body) + "\n" + codes)


@pytest.mark.parametrize("connect", ["000", "200"])
def test_named_denials_and_positive_control(connect):
    check(response(f"{connect} 200", {"serverName": "ext_MCCProposalPilot"}), "allowed")
    for case in ("path", "method"):
        check(response(f"{connect} 403", {"error": "policy_denied", "policy": "mcc_public_control"}), case)
    check(response("403 000", rc=56), "host")
    check(response("000 000", rc=7), "host")


@pytest.mark.parametrize("case, result", [
    ("allowed", response("200 200", {})),
    ("host", response("000 000", rc=28)),
    ("host", response("200 403")),
    ("path", response("200 403", {"message": "rate limited"})),
    ("method", response("200 403", {"error": "policy_denied", "policy": "other"})),
    ("path", response("200 200", {})),
])
def test_unrelated_failures_and_unexpected_access_are_not_denials(case, result):
    with pytest.raises(RuntimeError):
        check(result, case)
