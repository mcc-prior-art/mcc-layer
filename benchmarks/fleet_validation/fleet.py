"""F7 layer B: a fleet of real ``gateway.app`` processes on one host.

Builds the production configuration of ``deploy/pilot/docker-compose.yml``
without Docker: ``MCC_DEPLOYMENT_MODE=enforcement``, signed agents and
operators only, signed registry bundles with the rollback mark in Redis, every
governance registry on one real ``redis-server``, the Redis clock, and (profile
``consensus``) mandatory 3-of-3 consensus with gateway-issued challenges.

Gateways: ``replicas`` processes serving tenant-00 (one audience, as replicas
behind a load balancer) plus one process serving tenant-01. The forwarded
side effects go to ``recorder.py``, whose record count is the ground truth.
"""

from __future__ import annotations

import base64
import json
import os
import secrets
import subprocess
import sys
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Optional

import httpx
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from mcc_core import SigningKey
from mcc_core.registry_bundle import sign_bundle

ROOT = Path(__file__).resolve().parents[2]
TENANT_MAIN, TENANT_OTHER = "tenant-00", "tenant-01"


def principal(i: int) -> str:
    return f"agent/p{i:05d}"


def tenant_of(i: int, tenants: int) -> str:
    return f"tenant-{i % tenants:02d}"


def _pem(key: Ed25519PrivateKey, path: Path) -> str:
    path.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                       serialization.NoEncryption()))
    path.chmod(0o600)
    return str(path)


def free_port() -> int:
    from examples._demo_server import free_port as _free
    return _free()


@dataclass
class Agent:
    index: int
    principal_id: str
    tenant_id: str
    credential_id: str
    key: SigningKey


@dataclass
class Config:
    directory: Path
    agents: List[Agent]
    evaluators: List[SigningKey]
    issuer: SigningKey
    operator: SigningKey
    provisioning: Ed25519PrivateKey
    env: Dict[str, str] = field(default_factory=dict)

    def audience(self, tenant: str) -> str:
        return f"fleet-{tenant}"


def write_config(directory: Path, *, n: int = 3000, tenants: int = 10, seed: int = 7) -> Config:
    directory.mkdir(parents=True, exist_ok=True)
    agents = [Agent(i, principal(i), tenant_of(i, tenants), f"cred-{i:05d}",
                    SigningKey.generate(f"cred-{i:05d}")) for i in range(n)]
    evaluators = [SigningKey.generate(f"evaluator-{i + 1}") for i in range(3)]
    issuer = SigningKey.generate("fleet-mandates-1")
    operator = SigningKey.generate("op-cred-1")
    provisioning = Ed25519PrivateKey.generate()
    now = int(time.time())

    def write_bundle(name, kind, registry, version=1):
        doc = sign_bundle(registry, kind=kind, version=version, issued_at=now, private_key=provisioning)
        (directory / name).write_text(json.dumps(doc))
        return str(directory / name)

    agents_path = write_bundle("agents.bundle.json", "agents", {"agents": [
        {"credential_id": a.credential_id, "tenant_id": a.tenant_id, "principal_id": a.principal_id,
         "public_key": a.key.public_key_b64(), "status": "active"} for a in agents]})
    operators_path = write_bundle("operators.bundle.json", "operators", {"operators": [
        {"credential_id": "op-cred-1", "tenant_id": TENANT_MAIN, "principal_id": "operator/alice",
         "public_key": operator.public_key_b64(), "status": "active"}]})
    pub = base64.b64encode(provisioning.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw)).decode()
    (directory / "bundle.pub").write_text(pub)

    def trust(name, issuers):
        (directory / name).write_text(json.dumps({"issuers": [
            {"issuer_id": iid, "enabled": True,
             "keys": [{"kid": k.kid, "public_key_b64": k.public_key_b64(), "not_after": None}]}
            for iid, k in issuers]}))
        return str(directory / name)

    env = {
        "MCC_DEPLOYMENT_MODE": "enforcement",
        "MCC_TIME_TRUST_BACKEND": "redis",
        "MCC_GATEWAY_MODE": "inline",
        "MCC_GATEWAY_API_KEY": "fleet-" + secrets.token_urlsafe(32),
        "MCC_GATEWAY_OPERATOR_API_KEY": "",
        "MCC_GATEWAY_SIGNING_KEY_PATH": _pem(Ed25519PrivateKey.generate(), directory / "gateway.pem"),
        "MCC_GATEWAY_SIGNING_KEY_ID": "fleet-gateway",
        "MCC_APPROVER_SIGNING_KEY_PATH": _pem(Ed25519PrivateKey.generate(), directory / "approver.pem"),
        "MCC_APPROVER_KEY_ID": "fleet-approver",
        "MCC_AUDIT_INTEGRITY_ALLOW_EMPTY_BOOTSTRAP": "1",
        "MCC_AGENT_CREDENTIALS_CONFIG": agents_path,
        "MCC_OPERATOR_CREDENTIALS_CONFIG": operators_path,
        "MCC_REGISTRY_BUNDLE_PUBLIC_KEY": str(directory / "bundle.pub"),
        "MCC_REGISTRY_VERSION_BACKEND": "redis",
        "MCC_REQUIRE_SIGNED_AGENTS": "true",
        "MCC_TRUST_CONFIG": trust("trust.json", [("issuer/fleet", issuer)]),
        "MCC_CONSENSUS_TRUST_CONFIG": trust("consensus_trust.json",
                                            [(f"evaluator-{i + 1}", e) for i, e in enumerate(evaluators)]),
        "MCC_CONSENSUS_THRESHOLD": "3",
        **{f"MCC_{b}_BACKEND": "redis" for b in (
            "NONCE", "IDEMPOTENCY", "VELOCITY", "APPROVAL", "CHALLENGE", "REVOCATION", "PROPOSAL")},
    }
    return Config(directory, agents, evaluators, issuer, operator, provisioning, env)


class Process:
    def __init__(self, args: List[str], env: Dict[str, str], log: Path, port: int):
        self.port = port
        self.url = f"http://127.0.0.1:{port}"
        self.log = log
        self.proc = subprocess.Popen(args, cwd=ROOT, env=env, stdout=open(log, "wb"),
                                     stderr=subprocess.STDOUT)

    def wait_ready(self, path: str, timeout: float = 90.0, ok=(200,)) -> None:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if self.proc.poll() is not None:
                raise RuntimeError(f"process exited ({self.proc.returncode}):\n"
                                   + self.log.read_text(errors="replace")[-3000:])
            try:
                if httpx.get(self.url + path, timeout=2).status_code in ok:
                    return
            except httpx.HTTPError:
                pass
            time.sleep(0.2)
        raise RuntimeError(f"not ready after {timeout}s:\n" + self.log.read_text(errors="replace")[-3000:])

    def stop(self) -> None:
        if self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(timeout=15)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait(timeout=5)


def base_env() -> Dict[str, str]:
    env = {k: v for k, v in os.environ.items() if not k.startswith("MCC_")}
    env["PYTHONPATH"] = os.pathsep.join([str(ROOT / "src"), str(ROOT / "sdk/python/src"), str(ROOT)])
    return env


class Fleet:
    """Redis + recorder + gateways. ``profile``: ``consensus`` (3-of-3 votes and a
    challenge required on every execution) or ``mandates`` (signed mandates and
    approvals, no consensus)."""

    def __init__(self, config: Config, *, profile: str = "consensus", replicas: int = 3,
                 workers_per_gateway: int = 1):
        from tests.ha._redis_lab import RealRedisServer
        self.config, self.profile, self.replicas = config, profile, replicas
        self.workers = workers_per_gateway
        self.redis = RealRedisServer().start()
        self.recorder = Process([sys.executable, "-m", "benchmarks.fleet_validation.recorder",
                                 "--port", str(free_port())], base_env(),
                                config.directory / "recorder.log", 0)
        self.recorder.port = int(self.recorder.proc.args[-1])
        self.recorder.url = f"http://127.0.0.1:{self.recorder.port}"
        self.recorder.wait_ready("/health")
        self.gateways: List[Process] = []
        self.tenants: List[str] = []
        for i in range(replicas):
            self.gateways.append(self._gateway(TENANT_MAIN, i))
            self.tenants.append(TENANT_MAIN)
        self.gateways.append(self._gateway(TENANT_OTHER, replicas))
        self.tenants.append(TENANT_OTHER)
        for g in self.gateways:
            g.wait_ready("/ready")

    def gateway_env(self, tenant: str, index: int) -> Dict[str, str]:
        required = "1" if self.profile == "consensus" else ""
        return {**base_env(), **self.config.env,
                "MCC_REDIS_URL": self.redis.url,
                "MCC_GATEWAY_TENANT_ID": tenant,
                "MCC_AGENT_SIGNATURE_AUDIENCE": self.config.audience(tenant),
                "MCC_GATEWAY_AUDIT_LOG_PATH": str(self.config.directory / f"audit-{self.profile}-{index}.jsonl"),
                "MCC_REQUIRE_CONSENSUS": required, "MCC_REQUIRE_CHALLENGE": required,
                "MCC_UPSTREAM_BASE": self.recorder.url}

    def _gateway(self, tenant: str, index: int) -> Process:
        port = free_port()
        args = [sys.executable, "-m", "uvicorn", "gateway.app:app", "--host", "127.0.0.1",
                "--port", str(port), "--log-level", "warning", "--no-access-log"]
        if self.workers > 1:
            args += ["--workers", str(self.workers)]
        return Process(args, self.gateway_env(tenant, index),
                       self.config.directory / f"gateway-{self.profile}-{index}.log", port)

    def restart_gateway(self, index: int, **env_overrides: str) -> Process:
        old = self.gateways[index]
        old.stop()
        env = {**self.gateway_env(self.tenants[index], index), **env_overrides}
        args = list(old.proc.args)
        new = Process(args, env, self.config.directory / f"gateway-{self.profile}-{index}-restart.log",
                      old.port)
        self.gateways[index] = new
        return new

    def records(self) -> List[dict]:
        return httpx.get(self.recorder.url + "/records", timeout=30).json()["records"]

    def close(self) -> None:
        for g in self.gateways:
            g.stop()
        self.recorder.stop()
        self.redis.kill()


def _raw(key: SigningKey) -> str:
    return base64.b64encode(key._private_key.private_bytes(
        serialization.Encoding.Raw, serialization.PrivateFormat.Raw,
        serialization.NoEncryption())).decode()


def _key(raw: str, kid: str) -> SigningKey:
    return SigningKey(Ed25519PrivateKey.from_private_bytes(base64.b64decode(raw)), kid)


def save_agent_keys(config: Config) -> Path:
    """Test-only key material for the load drivers (separate processes).
    Written to the run's temp directory, mode 0600."""
    path = config.directory / "driver-keys.json"
    path.write_text(json.dumps({
        "agents": [[a.index, a.principal_id, a.tenant_id, a.credential_id, _raw(a.key)] for a in config.agents],
        "evaluators": [[e.kid, _raw(e)] for e in config.evaluators]}))
    path.chmod(0o600)
    return path


def load_agent_keys(directory: str) -> Config:
    doc = json.loads(Path(directory, "driver-keys.json").read_text())
    agents = [Agent(i, p, t, c, _key(k, c)) for i, p, t, c, k in doc["agents"]]
    evaluators = [_key(k, kid) for kid, k in doc["evaluators"]]
    return Config(Path(directory), agents, evaluators, None, None, None)
