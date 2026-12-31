"""Customer-side JSON ticket import for an Armadin Red pilot. No vendor API assumptions."""

import hashlib
import json
import re

from mcc_proposal.transport import ProposalBackend, ProposalBackendError

# The principal this importer submits as. Its MCC credential must be registered for it.
PRINCIPAL = "agent/remediation-import"
MAX_BYTES = 1_048_576
MAX_ROWS = 500
ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}")


def _unique(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("Duplicate field")
        result[key] = value
    return result


def _invalid_number(_):
    raise ValueError("Invalid number")


def _decode(raw: bytes):
    if len(raw) > MAX_BYTES:
        raise ValueError("Input exceeds 1 MiB")
    try:
        return json.loads(raw.decode("utf-8"), object_pairs_hook=_unique,
                          parse_constant=_invalid_number)
    except (UnicodeError, RecursionError, json.JSONDecodeError) as exc:
        raise ValueError("Invalid JSON input") from exc


def _id(value):
    if not isinstance(value, str) or not ID.fullmatch(value):
        raise ValueError("Expected a bounded identifier")
    return value


def _read(row, path):
    for name in path.split("."):
        if not isinstance(row, dict) or name not in row:
            raise ValueError("Missing mapped field")
        row = row[name]
    return _id(row)


def prepare(export: bytes, mapping: bytes) -> list[dict]:
    """Validate the whole batch before submission. Mapping belongs to the operator."""
    config = _decode(mapping)
    if not isinstance(config, dict) or set(config) != {"fields", "assets", "recommendations"}:
        raise ValueError("Invalid mapping")
    fields = config["fields"]
    if not isinstance(fields, dict) or set(fields) != {"finding_id", "asset", "recommendation"}:
        raise ValueError("Invalid field names")
    for path in fields.values():
        if not isinstance(path, str) or not path or not all(path.split(".")):
            raise ValueError("Invalid field path")
    if len(set(fields.values())) != len(fields):
        raise ValueError("Field paths must be distinct")
    for group in ("assets", "recommendations"):
        rules = config[group]
        if not isinstance(rules, dict) or not rules:
            raise ValueError("Missing allowlist")
        for source, target in rules.items():
            _id(source)
            _id(target)

    rows = _decode(export)
    if not isinstance(rows, list) or not 1 <= len(rows) <= MAX_ROWS:
        raise ValueError("Expected 1 to 500 tickets")
    requests = {}
    for row in rows:
        finding = _read(row, fields["finding_id"])
        asset = config["assets"].get(_read(row, fields["asset"]))
        category = config["recommendations"].get(_read(row, fields["recommendation"]))
        if not asset or not category:
            raise ValueError("Asset or recommendation outside configured scope")
        op = "armadin-review-v1-" + hashlib.sha256(finding.encode("ascii")).hexdigest()
        request = {
            "logical_operation_id": op,
            "actor": PRINCIPAL,
            "action": "review_remediation",
            "resource": asset,
            "payload": {"finding_id": finding, "recommendation": category},
        }
        if requests.setdefault(op, request) != request:
            raise ValueError("Conflicting tickets for one finding")
    return list(requests.values())


async def import_tickets(export: bytes, mapping: bytes, *, backend: ProposalBackend,
                         credential: str) -> list[dict]:
    """Submit through MCC and require matching read-back. No execution interface."""
    requests = prepare(export, mapping)
    if not isinstance(credential, str) or not credential.strip():
        raise ValueError("Missing MCC credential")
    receipts = []
    for request in requests:
        op = request["logical_operation_id"]
        receipt = await backend.submit_proposal(credential=credential, request=request)
        if (not isinstance(receipt, dict) or receipt.get("contract_version") != "v1"
                or receipt.get("accepted") is not True or receipt.get("status") != "PROPOSED"
                or receipt.get("logical_operation_id") != op
                or not isinstance(receipt.get("proposal_binding"), str)
                or not re.fullmatch(r"sha256:[a-f0-9]{64}", receipt["proposal_binding"])):
            raise ProposalBackendError("No valid PROPOSED receipt")
        status = await backend.get_operation_status(credential=credential, logical_operation_id=op)
        if not isinstance(status, dict) or any(status.get(k) != receipt[k] for k in
                ("contract_version", "logical_operation_id", "proposal_binding", "status")):
            raise ProposalBackendError("Operation status does not match receipt")
        receipts.append({k: receipt[k] for k in ("logical_operation_id", "proposal_binding", "status")})
    return receipts
