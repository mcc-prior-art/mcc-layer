"""Optional structural check against the OpenShell 0.1.14 SDK wire schema."""

from pathlib import Path

import yaml
from google.protobuf.json_format import ParseDict
from openshell._proto.sandbox_pb2 import NetworkEnforcementMode, SandboxPolicy


def main():
    data = yaml.safe_load(Path(__file__).with_name("openshell.yaml").read_text())
    endpoint = data["network_policies"]["mcc_pilot"]["endpoints"][0]
    # OpenShell YAML uses short enum names. Protobuf JSON expects full symbols.
    if endpoint["enforcement"] != "enforce":
        raise ValueError("Expected enforce mode")
    endpoint["enforcement"] = NetworkEnforcementMode.Value("NETWORK_ENFORCEMENT_MODE_ENFORCE")
    policy = ParseDict(data, SandboxPolicy())
    print(policy.network_policies["mcc_pilot"])


if __name__ == "__main__":
    main()
