"""Signed registry bundles (F2, section 3.B of the fleet hardening plan).

The agent and operator credential registries used to be plain JSON files.
Anyone who could write the file could add an agent, un-revoke a credential or
put back an older copy, and every service would load it.

A signed bundle wraps the same registry::

    {"bundle": {"format": "mcc-registry-bundle/1",
                "kind": "agents",                 # or "operators"
                "version": 7,                     # monotonic, >= 1
                "issued_at": 1798761600,          # unix seconds
                "registry": {"agents": [...]}},   # the unchanged registry
     "signature": "<base64 Ed25519 over canonical_bytes(bundle)>"}

* The provisioning key is held by the operator, outside the services; a
  service holds only its public key (``MCC_REGISTRY_BUNDLE_PUBLIC_KEY``, a file
  with the base64 raw Ed25519 public key). ``scripts/sign_registry_bundle.py``
  signs.
* ``kind`` is signed, so an agents bundle cannot be loaded as the operators
  registry or the other way round.
* Rollback protection: every service records the highest ``version`` it has
  accepted per (kind, public key) in a shared store
  (``MCC_REGISTRY_VERSION_BACKEND=redis``; ``memory`` is for tests and the
  reference mode only). A bundle older than that is refused. The same version
  is accepted again (restarts, several replicas).
* Enforcement mode (``MCC_DEPLOYMENT_MODE=enforcement``): a configured registry
  must be a signed bundle and the high-water store must be Redis. Reference
  mode accepts a plain registry as before; a bundle there is verified all the
  same, never unwrapped without its signature.

What it does NOT do: the check runs when a service loads its registry, i.e. at
startup. Revoking a credential on running services remains the job of the
shared revocation list (``AgentAuthMiddleware`` in ``mcc_core.agent_signature``), not of a new bundle.
If the Redis holding the high-water mark loses its data, an older bundle
signed with the same key is accepted again until a newer one is loaded.
"""
from __future__ import annotations

import base64
import hashlib
import json
from typing import Any, Mapping, Optional

from .agent_identity import AgentCredentialConfigError, _load_public_key
from .signing import canonical_bytes

BUNDLE_FORMAT = "mcc-registry-bundle/1"
KINDS = ("agents", "operators")
_BUNDLE_FIELDS = {"format", "kind", "version", "issued_at", "registry"}

# Atomic "raise the high-water mark, never lower it": returns the stored value
# after the call. A lower version leaves the key unchanged and is refused by
# the caller.
_ADVANCE_LUA = """
local cur = tonumber(redis.call('GET', KEYS[1]) or '0')
local v = tonumber(ARGV[1])
if v > cur then redis.call('SET', KEYS[1], ARGV[1]); return v end
return cur
"""


class RegistryBundleError(AgentCredentialConfigError):
    """A registry bundle that must not be loaded. Subclass of the registry
    config error, so every service already refuses to start on it."""


class InMemoryRegistryVersionStore:
    """Process-local high-water marks: tests and reference mode only."""

    def __init__(self) -> None:
        self._marks: dict = {}

    def advance(self, key: str, version: int) -> int:
        cur = self._marks.get(key, 0)
        if version > cur:
            self._marks[key] = version
            return version
        return cur


class RedisRegistryVersionStore:
    """Shared high-water marks in Redis. ``client`` is a synchronous
    ``redis.Redis`` (the check runs once, at startup, outside any event loop).
    Any error propagates: no mark, no load."""

    def __init__(self, client: Any) -> None:
        self._client = client

    def advance(self, key: str, version: int) -> int:
        return int(self._client.eval(_ADVANCE_LUA, 1, key, str(version)))


def version_store_from_env(env: Mapping[str, str], *, enforcement: bool):
    backend = (env.get("MCC_REGISTRY_VERSION_BACKEND") or "memory").strip().lower()
    if backend == "memory":
        if enforcement:
            raise RegistryBundleError(
                "MCC_DEPLOYMENT_MODE=enforcement refuses MCC_REGISTRY_VERSION_BACKEND=memory: "
                "a restarted service would accept an older registry bundle; use redis")
        return InMemoryRegistryVersionStore()
    if backend == "redis":
        url = (env.get("MCC_REDIS_URL") or "").strip()
        if not url:
            raise RegistryBundleError("MCC_REGISTRY_VERSION_BACKEND=redis requires MCC_REDIS_URL")
        import redis  # the same optional dependency every Redis registry uses
        return RedisRegistryVersionStore(redis.Redis.from_url(
            url, socket_timeout=2.0, socket_connect_timeout=2.0, decode_responses=True))
    raise RegistryBundleError(
        f"unknown MCC_REGISTRY_VERSION_BACKEND={backend!r}; expected 'memory' or 'redis'")


def public_key_from_env(env: Mapping[str, str]):
    """The provisioning public key, or None when not configured."""
    path = (env.get("MCC_REGISTRY_BUNDLE_PUBLIC_KEY") or "").strip()
    if not path:
        return None, None
    try:
        with open(path, "r", encoding="utf-8") as f:
            value = f.read().strip()
    except OSError as exc:
        raise RegistryBundleError(f"cannot read MCC_REGISTRY_BUNDLE_PUBLIC_KEY {path!r}: {exc}") from exc
    key = _load_public_key(value, "MCC_REGISTRY_BUNDLE_PUBLIC_KEY")
    return key, hashlib.sha256(base64.b64decode(value)).hexdigest()[:32]


def is_bundle(document: Any) -> bool:
    return isinstance(document, dict) and "bundle" in document


def verify_bundle(document: Any, *, kind: str, public_key: Any, key_id: str,
                  version_store: Any) -> dict:
    """The registry inside a valid bundle; raises RegistryBundleError otherwise.
    Order: shape, signature, kind, version, then the rollback check -- the
    high-water mark moves only for a bundle that passed everything else."""
    if kind not in KINDS:
        raise RegistryBundleError(f"unknown registry kind {kind!r}")
    if not isinstance(document, dict) or set(document) != {"bundle", "signature"}:
        raise RegistryBundleError('a registry bundle must be {"bundle": {...}, "signature": "..."}')
    bundle, signature = document["bundle"], document["signature"]
    if not isinstance(bundle, dict) or set(bundle) != _BUNDLE_FIELDS:
        raise RegistryBundleError(f"bundle must have exactly the fields {sorted(_BUNDLE_FIELDS)}")
    try:
        raw_signature = base64.b64decode(signature, validate=True)
        public_key.verify(raw_signature, canonical_bytes(bundle))
    except Exception as exc:  # any failure is a refusal, never a load
        raise RegistryBundleError("registry bundle signature is not valid for the provisioning key") from exc
    if bundle["format"] != BUNDLE_FORMAT:
        raise RegistryBundleError(f"unsupported registry bundle format {bundle['format']!r}")
    if bundle["kind"] != kind:
        raise RegistryBundleError(
            f"registry bundle is for {bundle['kind']!r}, this registry is {kind!r}")
    version, issued_at = bundle["version"], bundle["issued_at"]
    for name, value in (("version", version), ("issued_at", issued_at)):
        if isinstance(value, bool) or not isinstance(value, int) or value < 1:
            raise RegistryBundleError(f"registry bundle {name} must be a positive integer")
    if not isinstance(bundle["registry"], dict):
        raise RegistryBundleError("registry bundle registry must be an object")
    mark_key = f"mcc:registry_bundle:{kind}:{key_id}:version"
    try:
        highest = version_store.advance(mark_key, version)
    except Exception as exc:  # no recorded high-water mark, no load
        raise RegistryBundleError(
            f"cannot check the registry bundle version against the shared high-water mark: "
            f"{type(exc).__name__}") from exc
    if version < highest:
        raise RegistryBundleError(
            f"registry bundle version {version} is older than version {highest} already "
            "loaded with this provisioning key (rollback refused)")
    return bundle["registry"]


def load_registry_document(path: str, *, kind: str,
                           env: Optional[Mapping[str, str]] = None) -> dict:
    """Read the registry file at ``path`` and return the registry document
    (``{"agents": [...]}`` / ``{"operators": [...]}``) to validate as before.

    * Provisioning key configured: the file must be a valid bundle.
    * Not configured, enforcement mode: refused.
    * Not configured, reference mode: a plain registry is returned as is; a
      bundle is refused (it cannot be verified).
    """
    import os
    from .deployment_mode import is_enforcement_mode

    env = os.environ if env is None else env
    enforcement = is_enforcement_mode(env)
    try:
        with open(path, "r", encoding="utf-8") as f:
            document = json.load(f)
    except (OSError, ValueError) as exc:
        raise AgentCredentialConfigError(f"cannot load {kind} credential config {path!r}: {exc}") from exc
    public_key, key_id = public_key_from_env(env)
    if public_key is None:
        if enforcement:
            raise RegistryBundleError(
                f"MCC_DEPLOYMENT_MODE=enforcement requires the {kind} registry to be a signed "
                "bundle: set MCC_REGISTRY_BUNDLE_PUBLIC_KEY (see scripts/sign_registry_bundle.py)")
        if is_bundle(document):
            raise RegistryBundleError(
                f"{path!r} is a signed registry bundle but MCC_REGISTRY_BUNDLE_PUBLIC_KEY is not set")
        return document
    return verify_bundle(document, kind=kind, public_key=public_key, key_id=key_id,
                         version_store=version_store_from_env(env, enforcement=enforcement))


def sign_bundle(registry: dict, *, kind: str, version: int, issued_at: int,
                private_key: Any) -> dict:
    """Operator side (``scripts/sign_registry_bundle.py``, tests)."""
    registry = json.loads(json.dumps(registry))   # a copy: later edits of the caller's dict change nothing
    bundle = {"format": BUNDLE_FORMAT, "kind": kind, "version": version,
              "issued_at": issued_at, "registry": registry}
    signature = private_key.sign(canonical_bytes(bundle))
    return {"bundle": bundle, "signature": base64.b64encode(signature).decode("ascii")}


__all__ = [
    "BUNDLE_FORMAT", "KINDS", "InMemoryRegistryVersionStore", "RedisRegistryVersionStore",
    "RegistryBundleError", "is_bundle", "load_registry_document", "public_key_from_env",
    "sign_bundle", "verify_bundle", "version_store_from_env",
]
