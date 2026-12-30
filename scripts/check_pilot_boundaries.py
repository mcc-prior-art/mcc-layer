"""Require a real pass for one selected pilot test in a disposable container."""

import argparse
import os
import subprocess

import pytest

CASES = {
    "replay": "tests/test_pilot_release.py::test_redis_replay_protection_active",
    "permissions": "tests/test_pilot_deployment.py::test_pilot_state_shared_group_runtime_access",
    "partition": (
        "tests/ha/test_fault_matrix.py::"
        "test_network_partition_approximation_blocks_closed_and_fully_recovers"
    ),
}


class RequirePass:
    def __init__(self, node):
        self.node = node
        self.reports = []

    def pytest_runtest_logreport(self, report):
        if report.nodeid == self.node:
            self.reports.append((report.when, report.outcome, hasattr(report, "wasxfail")))

    def passed(self):
        return self.reports == [(phase, "passed", False) for phase in ("setup", "call", "teardown")]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("case", choices=CASES)
    case = parser.parse_args().case
    node = CASES[case]
    if case == "replay":
        # This dedicated instance lives only for the lifetime of this container.
        subprocess.run([
            "redis-server", "--bind", "127.0.0.1", "--port", "6379",
            "--save", "", "--appendonly", "no", "--dir", "/tmp", "--daemonize", "yes",
        ], check=True)
        os.environ["MCC_REDIS_URL"] = "redis://127.0.0.1:6379/0"
        from redis import Redis
        from redis.exceptions import ConnectionError
        from time import sleep

        with Redis.from_url(os.environ["MCC_REDIS_URL"], socket_timeout=1) as client:
            for _ in range(50):
                try:
                    if client.ping():
                        break
                except ConnectionError:
                    pass
                sleep(0.1)
            else:
                raise SystemExit("Local Redis did not become ready")

    required = RequirePass(node)
    status = pytest.main(["-v", "-ra", node], plugins=[required])
    if status != pytest.ExitCode.OK or not required.passed():
        raise SystemExit(f"Required test did not pass exactly once: {node} {required.reports}")


if __name__ == "__main__":
    main()
