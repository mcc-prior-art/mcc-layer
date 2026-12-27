import json

import pytest

from examples import ticket_to_gate as demo

RAW = (demo.FIXTURES / "example.json").read_bytes()


def test_ticket_to_gate(tmp_path):
    result = demo.run(tmp_path, RAW)
    assert result["rows"] == 2
    assert result["review"]["status"] == "PROPOSED"
    assert result["changes"] == 1
    assert result["audit_events"] == 10 and result["audit_valid"]
    events = [json.loads(line) for line in (tmp_path / "audit.jsonl").read_text().splitlines()]
    assert events[-3]["payload"] == demo.pilot.proposal(result["report"])
    assert events[-3]["gate"] == "VERIFIED"


@pytest.mark.parametrize("raw", [RAW.replace(b"demo-01", b"demo-02"), b"[]",
                                 RAW.replace(b"demo-01", b"demo-02", 1)])
def test_unexpected_findings_stop_before_issuer(tmp_path, raw):
    with pytest.raises(ValueError):
        demo.run(tmp_path, raw)
    assert not list(tmp_path.iterdir())


def test_wrong_binding_stops_before_issuer(tmp_path, monkeypatch):
    real_import = demo.import_tickets

    async def mismatch(*args, **kwargs):
        receipt, = await real_import(*args, **kwargs)
        return [dict(receipt, proposal_binding="sha256:" + "0" * 64)]

    monkeypatch.setattr(demo, "import_tickets", mismatch)
    with pytest.raises(ValueError, match="receipt"):
        demo.run(tmp_path, RAW)
    assert not list(tmp_path.iterdir())
