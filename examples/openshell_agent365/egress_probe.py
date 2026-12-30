"""Read-only network controls. No credentials or proposal data cross the proxy."""

import json
import subprocess

ROOT = ("https://raw.githubusercontent.com/mcc-prior-art/mcc-layer/"
        "93ab4d15876c19c4ca4123696da0e3b5d5ada158/examples/openshell_agent365/agent365.json")


def check(response, expected):
    body, sep, codes = response.stdout.rpartition("\n")
    if not sep:
        raise RuntimeError("No curl status")
    if expected == "host":
        # Provisional only. The runner also requires a matching OpenShell deny log.
        if (response.returncode, codes) not in {(56, "403 000"), (7, "000 000")}:
            raise RuntimeError(f"Expected refused connection, got {response.returncode}, {codes}")
        return
    response.check_returncode()
    data = json.loads(body)
    # Transparent interception has no explicit CONNECT response (000).
    if expected == "allowed":
        if codes not in ("000 200", "200 200") or data.get("serverName") != "ext_MCCProposalPilot":
            raise RuntimeError(f"Missing positive HTTPS control: {codes}")
    elif expected in ("method", "path"):
        if (codes not in ("000 403", "200 403") or data.get("error") != "policy_denied"
                or data.get("policy") != "mcc_public_control"):
            raise RuntimeError(f"Missing named proxy denial for {expected}: {codes}")
    else:
        raise ValueError(expected)


def main():
    failures = []
    for case, method, url in [
        ("allowed", "GET", ROOT),
        ("path", "GET", ROOT.replace("agent365.json", "README.md")),
        ("method", "OPTIONS", ROOT),
        ("host", "GET", "https://example.org/"),
        ("allowed", "GET", ROOT),
    ]:
        response = subprocess.run(
            ["/usr/bin/curl", "-q", "-sS", "--max-time", "20", "-X", method,
             "--write-out", "\n%{http_connect} %{http_code}", url],
            text=True, capture_output=True, timeout=25, check=False,
        )
        try:
            check(response, case)
        except (RuntimeError, ValueError, subprocess.CalledProcessError) as exc:
            failures.append(f"{case}: {exc}")
        else:
            print(f"HTTPS {case}: {method} {url} {response.stdout.splitlines()[-1]}")
    if failures:
        raise RuntimeError("; ".join(failures))
    print("Client controls complete; require host deny log")


if __name__ == "__main__":
    main()
