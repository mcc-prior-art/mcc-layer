#!/usr/bin/env python3
r"""Send one request signed with a provisioned key, as an agent or an operator.

    python scripts/signed_request.py --as operator --credential op/credential.json \
        --audience gateway-prod GET  https://gateway/approvals/<id>/review
    python scripts/signed_request.py --as operator --credential … --audience … \
        POST https://gateway/approvals/<id>/approve --json '{"review_digest": "…"}'

The curl of the runbooks: a signature covers one exact request, so it cannot be
typed into a header. Prints the answer; exits 1 unless it is a 2xx.
``--audience`` is the service's MCC_AGENT_SIGNATURE_AUDIENCE.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "sdk" / "python" / "src"))

from mcc_client.request_signing import OperatorRequestSigner, RequestSigner  # noqa: E402


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("method", choices=("GET", "POST"))
    ap.add_argument("url")
    ap.add_argument("--as", choices=("agent", "operator"), required=True, dest="role")
    ap.add_argument("--credential", required=True, help="the credential file")
    ap.add_argument("--audience", required=True)
    ap.add_argument("--json", type=json.loads, default=None, dest="body")
    args = ap.parse_args(argv)
    kind = OperatorRequestSigner if args.role == "operator" else RequestSigner
    signer = kind.from_credential_file(args.credential, audience=args.audience)
    with signer.httpx_client(timeout=15.0) as client:
        r = client.request(args.method, args.url, json=args.body)
    print(r.text)
    if not r.is_success:
        print(f"HTTP {r.status_code}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
