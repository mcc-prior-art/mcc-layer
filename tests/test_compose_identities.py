"""Every pilot stack authenticates agents and operators by signature.

Static check over all Compose files, so that a new stack or service cannot bring
bearer keys back unnoticed.
"""
from __future__ import annotations

import copy
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
# main.py's development stack ships no agents: its registry is the user's own.
WITHOUT_AGENTS = {"docker-compose.yml"}
FILES = sorted(p for p in (*ROOT.glob("docker-compose*.yml"), *ROOT.glob("deploy/**/docker-compose*.yml"))
               if str(p.relative_to(ROOT)) not in WITHOUT_AGENTS)
SHARED_OPERATOR_KEYS = ("MCC_GATEWAY_OPERATOR_API_KEY", "MCC_EGRESS_OPERATOR_API_KEY")
PRIVATE = ("/run/mcc-agent", "/run/mcc-operator", "/run/mcc-evaluator")


def _env(service):
    env = service.get("environment") or {}
    if isinstance(env, list):
        env = dict(item.partition("=")[::2] for item in env)
    return {k: "" if v is None else str(v) for k, v in env.items()}


def _mounts(service):
    """target -> source"""
    return {v.split(":")[1]: (v.split(":")[0], v.split(":")[2:]) for v in service.get("volumes") or []}


def problems(doc):
    services = doc["services"]
    found, audiences, holders = [], {}, {}
    for name, service in services.items():
        env = _env(service)
        for key in SHARED_OPERATOR_KEYS:
            if env.get(key):
                found.append(f"{name}: shared operator key {key}")
        for target in PRIVATE:
            source, mode = _mounts(service).get(target, (None, None))
            if source is not None:
                holders.setdefault(source, []).append(name)
                if mode != ["ro"]:
                    found.append(f"{name}: {target} is writable")
        if "MCC_AGENT_CREDENTIALS_CONFIG" not in env:
            continue
        # A service that authenticates agents.
        if env.get("MCC_REQUIRE_SIGNED_AGENTS") != "true":
            found.append(f"{name}: accepts bearer keys")
        audience = env.get("MCC_AGENT_SIGNATURE_AUDIENCE")
        if not audience or audience in audiences:
            found.append(f"{name}: audience {audience!r} is missing or shared with {audiences.get(audience)}")
        audiences[audience] = name
        for backend in ("MCC_NONCE_BACKEND", "MCC_REVOCATION_BACKEND"):
            if env.get(backend) != "redis":
                found.append(f"{name}: {backend} is not shared")
        # An env_file may still carry the shared key of an older deployment.
        if service.get("env_file") and "MCC_OPERATOR_CREDENTIALS_CONFIG" in env and not any(
                k in env for k in SHARED_OPERATOR_KEYS):
            found.append(f"{name}: an operator key from env_file is not cleared")
        allowed = PRIVATE[2] if env.get("MCC_EVALUATOR_KEYS_DIR") == PRIVATE[2] else None
        if any(mount in _mounts(service) for mount in PRIVATE if mount != allowed):
            found.append(f"{name}: a verifying service holds a private key")
    for source, names in holders.items():
        if len(names) > 1:
            found.append(f"{source} is mounted by {names}")
    for name, service in services.items():
        env = _env(service)
        for setting, target in (("MCC_AGENT_CREDENTIAL_FILE", PRIVATE[0]),
                                ("MCC_OPERATOR_CREDENTIAL_FILE", PRIVATE[1])):
            if setting in env:
                if target not in _mounts(service):
                    found.append(f"{name}: {setting} without its volume")
                if env.get("MCC_AGENT_SIGNATURE_AUDIENCE") not in audiences:
                    found.append(f"{name}: signs for an audience that no service has")
                urls = [u for u in env.get("MCC_QUORUM_URL", "").split(",") if u]
                names = [a for a in env.get("MCC_QUORUM_SIGNATURE_AUDIENCE", "").split(",") if a]
                if [audiences.get(a) for a in names] != [u.split("//")[1].split(":")[0] for u in urls]:
                    found.append(f"{name}: signs for a quorum audience that no service has")
    # One stolen key must not be a quorum.
    evaluators = [n for n, s in services.items() if "MCC_EVALUATOR_KEYS_DIR" in _env(s)]
    if evaluators:
        threshold = max(int(_env(s).get("MCC_CONSENSUS_THRESHOLD") or 3) for s in services.values())
        if len(evaluators) < threshold:
            found.append(f"{len(evaluators)} evaluator service(s) for {threshold} votes")
        for n in evaluators:
            if PRIVATE[2] not in _mounts(services[n]):
                found.append(f"{n}: evaluator key outside its own volume")
    return found


@pytest.mark.parametrize("path", FILES, ids=lambda p: str(p.relative_to(ROOT)))
def test_stack_accepts_signatures_only(path):
    doc = yaml.safe_load(path.read_text(encoding="utf-8"))
    assert problems(doc) == []
    envs = [_env(s) for s in doc["services"].values()]
    # Not vacuous: something verifies agents, and somebody signs.
    assert any("MCC_AGENT_CREDENTIALS_CONFIG" in e for e in envs)
    assert any("MCC_OPERATOR_CREDENTIALS_CONFIG" in e for e in envs)
    assert any("MCC_AGENT_CREDENTIAL_FILE" in e for e in envs)


@pytest.mark.parametrize("change, expected", [
    (lambda s: s.pop("evaluator-3"), "2 evaluator service(s)"),
    (lambda s: s["evaluator-2"].update(volumes=s["evaluator-1"]["volumes"]), "is mounted by"),
    (lambda s: s["mcc-gateway"]["volumes"].append("evaluator-key-1:/run/mcc-evaluator:ro"), "verifying service holds"),
    (lambda s: s["evaluator-1"]["environment"].update(MCC_EVALUATOR_KEYS_DIR="/config"), "verifying service holds"),
])
def test_the_check_wants_separate_evaluators(change, expected):
    doc = copy.deepcopy(yaml.safe_load((ROOT / "docker-compose.pilot-voltagent.yml").read_text(encoding="utf-8")))
    change(doc["services"])
    assert any(expected in p for p in problems(doc)), problems(doc)


def test_all_stacks_are_covered():
    assert len(FILES) == 7


@pytest.mark.parametrize("change, expected", [
    (lambda s: s["mcc-gateway"]["environment"].pop("MCC_REQUIRE_SIGNED_AGENTS"), "accepts bearer keys"),
    (lambda s: s["mcc-gateway"]["environment"].update(MCC_GATEWAY_OPERATOR_API_KEY="k"), "shared operator key"),
    (lambda s: s["pilot-agent"]["volumes"].append("operator-cred:/run/mcc-operator:ro"), "is mounted by"),
    (lambda s: s["mcc-gateway"]["volumes"].append("x:/run/mcc-operator:ro"), "verifying service holds"),
    (lambda s: s["pilot-agent"]["environment"].update(MCC_AGENT_SIGNATURE_AUDIENCE="x"), "no service has"),
    (lambda s: s["mcc-gateway"]["environment"].pop("MCC_REVOCATION_BACKEND"), "is not shared"),
])
def test_the_check_finds_what_it_is_for(change, expected):
    doc = copy.deepcopy(yaml.safe_load((ROOT / "docker-compose.notify-pilot.yml").read_text(encoding="utf-8")))
    change(doc["services"])
    assert any(expected in p for p in problems(doc))
