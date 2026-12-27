"""Read-only network controls. No credentials or proposal data cross the proxy."""

import json
import subprocess

ROOT = "https://api.github.com/repos/octocat/Hello-World"


def check(response, expected):
    body, sep, codes = response.stdout.rpartition("\n")
    if not sep:
        raise RuntimeError("No curl status")
    if expected == "host":
        # A proxy CONNECT refusal, never a timeout, DNS or TLS failure.
        if response.returncode != 56 or codes != "403 000":
            raise RuntimeError(f"Expected CONNECT refusal, got {response.returncode}, {codes}")
        return
    response.check_returncode()
    data = json.loads(body)
    # Transparent interception has no explicit CONNECT response (000).
    if expected == "allowed":
        if codes not in ("000 200", "200 200") or data.get("full_name") != "octocat/Hello-World":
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
        ("path", "GET", ROOT + "/branches"),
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
    print("OpenShell egress controls passed")


if __name__ == "__main__":
    main()
