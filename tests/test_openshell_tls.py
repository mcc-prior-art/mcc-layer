"""Local checks without the optional MCP SDK or a running gateway."""

import asyncio
import json
import socket
import ssl
from pathlib import Path

import pytest
from fastapi import FastAPI

from examples._demo_server import DemoServer, free_port
from examples.openshell_agent365.authority_probe import PREFIX, expected_receipt
from examples.openshell_agent365.authorizer import request, run, service
from examples.openshell_agent365.tls_fixture import loopback_tls


def test_certificate_trust_and_cleanup():
    port = free_port()
    with loopback_tls() as (identity, trust), DemoServer(FastAPI(), port, ssl_certfile=identity):
        def connect(context, hostname):
            with socket.create_connection(("127.0.0.1", port), timeout=3) as sock:
                with context.wrap_socket(sock, server_hostname=hostname) as tls:
                    assert tls.getpeercert()

        connect(trust, "127.0.0.1")
        with pytest.raises(ssl.SSLCertVerificationError):
            connect(ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT), "127.0.0.1")
        with pytest.raises(ssl.SSLCertVerificationError):
            connect(trust, "wrong.invalid")
    assert not Path(identity).exists()


def test_service_rejects_changed_requests_before_single_issue():
    receipt = expected_receipt()
    with service() as (client, _):
        for change in ({"accepted": 1}, {"status": "ALLOW"}, {"proposal_binding": "other"},
                       {"logical_operation_id": "other"}, {"issuer": "agent"}):
            assert request(client, json.dumps(receipt | change, sort_keys=True)) == {"decision": "DENY"}
        record = json.dumps(receipt, sort_keys=True)
        assert request(client, record)["decision"] == "ALLOW"
        assert request(client, record) == {"decision": "DENY"}


def test_service_token_verified_once():
    asyncio.run(run(PREFIX + json.dumps(expected_receipt(), sort_keys=True)))


def test_missing_or_duplicate_receipt():
    record = PREFIX + json.dumps(expected_receipt(), sort_keys=True)
    for output in ("", record + "\n" + record):
        with pytest.raises(ValueError):
            asyncio.run(run(output))
