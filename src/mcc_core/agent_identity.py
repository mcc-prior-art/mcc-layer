"""Per-agent authenticated identity (V05 remediation, part 2).

PR #134 bound every signed mandate to a tenant. Within a tenant, though, the
gateway authenticated only the TENANT: one shared agent API key per mount.
``actor`` was a request field. So any caller holding that shared key could
execute a copied mandate by naming its subject as ``actor`` (reproduced on
main @ 1f0bd3a).

This module provides the server-controlled mapping

    presented credential (X-API-Key)  ->  (tenant_id, principal_id)

and the trusted :class:`AuthenticatedAgent` context the HTTP layer passes
explicitly into ``GovernanceService``.

Credential registry (``MCC_AGENT_CREDENTIALS_CONFIG``, a JSON file)::

    {"agents": [
      {"credential_id": "cred-payments-bot-1",
       "tenant_id": "tenant-1",
       "principal_id": "agent/payments-bot",
       "key_sha256": "<64 lowercase hex: sha256 of the raw key>",
       "status": "active"}            # or "revoked"
    ]}

* The server stores only SHA-256 hashes; the raw key is given to the agent
  only (see ``scripts/generate_agent_credential.py``).
* A credential maps to exactly ONE (tenant, principal). A principal may hold
  several active credentials, so a key can be rotated with no gap: add the
  new one, deploy it, then mark the old one ``revoked``.
* Fail-closed loading: a malformed file, an unknown field, a bad hash, an
  empty id, an unknown status, or a duplicate ``key_sha256`` /
  ``credential_id`` refuses to load -- never a partial registry.
* An entry with ``"public_key"`` (base64 of a raw Ed25519 public key) instead of
  ``key_sha256`` belongs to an agent that signs its requests. No bearer key
  exists for it (see ``mcc_core.agent_signature``).

Identity modes (``MCC_AGENT_IDENTITY_MODE``; server-side only):

* ``strict`` (default): identity routes require a registered, active
  credential of the mount's tenant. The authenticated principal must equal
  the requested ``actor`` and the signed mandate ``subject``. The mount's
  shared tenant key grants NO identity on those routes.
* ``legacy-shared-key``: explicit compatibility. The shared tenant key is
  accepted on identity routes and ``actor`` is caller-asserted, which is the
  pre-remediation behaviour. It gives NO protection against within-tenant
  impersonation. A registered credential is still enforced exactly as in
  strict mode.

What a bearer key does NOT do: it authenticates whoever presents it, so a
stolen key is a stolen identity until it is revoked. Register the agent with a
``public_key`` to remove that secret.
"""
from __future__ import annotations

import base64
import hashlib
import json
import re
from dataclasses import dataclass
from types import MappingProxyType
from typing import Any, Dict, Mapping, Optional

AGENT_IDENTITY_STRICT = "strict"
AGENT_IDENTITY_LEGACY = "legacy-shared-key"
AGENT_IDENTITY_MODES = (AGENT_IDENTITY_STRICT, AGENT_IDENTITY_LEGACY)

_HEX64 = re.compile(r"[0-9a-f]{64}")
_FIELDS = {"credential_id", "tenant_id", "principal_id", "status"}
_PROOFS = {"key_sha256", "public_key"}          # exactly one of them
_STATUSES = ("active", "revoked")


class AgentCredentialConfigError(ValueError):
    """The agent credential registry is malformed or ambiguous (fail closed)."""


class AgentIdentityError(PermissionError):
    """An identity-bound request is not authorized for the asserted actor."""


@dataclass(frozen=True)
class AuthenticatedAgent:
    """The TRUSTED, server-resolved identity of an individually
    authenticated agent. The HTTP layer creates it only from a registered
    credential. A direct library caller that constructs one is asserting it
    authenticated that agent itself -- that is the library trust boundary."""

    tenant_id: str
    principal_id: str
    credential_id: str


def _load_public_key(value: Any, where: str) -> Any:
    """Strict: canonical base64 of exactly 32 bytes, and not a low-order point,
    for which signatures exist that nobody made."""
    from .signing import public_key_from_b64
    try:
        raw = base64.b64decode(value, validate=True)
        if len(raw) != 32 or base64.b64encode(raw).decode("ascii") != value:
            raise ValueError("not canonical base64 of 32 bytes")
        if _is_low_order(raw):
            raise ValueError("a low-order point")
        return public_key_from_b64(value)
    except (TypeError, ValueError) as exc:
        raise AgentCredentialConfigError(
            f"{where} must be a base64 Ed25519 public key: {exc}") from exc


def _is_low_order(raw: bytes) -> bool:
    p = 2**255 - 19
    y = int.from_bytes(raw, "little") & (2**255 - 1)
    order_8 = 0x7a03ac9277fdc74ec6cc392cfa53202a0f67100d760b3cba4fd84d3d706a17c7
    return y % p in (0, 1, p - 1, order_8, p - order_8)


def hash_agent_key(raw_key: str) -> str:
    """The registry form of a raw agent key: lowercase hex SHA-256."""
    return hashlib.sha256(raw_key.encode("utf-8")).hexdigest()


def agent_registry_from_env(env: Mapping[str, str]) -> Optional["AgentCredentialRegistry"]:
    """F1b: the hash-only registry named by ``MCC_AGENT_CREDENTIALS_CONFIG``,
    or ``None`` when unset. A set-but-unusable file raises
    (AgentCredentialConfigError) -- never a silent fallback."""
    path = (env.get("MCC_AGENT_CREDENTIALS_CONFIG") or "").strip()
    return AgentCredentialRegistry.from_file(path, env) if path else None


def agent_identity_mode_from_env(env: Mapping[str, str]) -> str:
    raw = (env.get("MCC_AGENT_IDENTITY_MODE") or "").strip()
    mode = raw or AGENT_IDENTITY_STRICT
    if mode not in AGENT_IDENTITY_MODES:
        raise ValueError(
            f"MCC_AGENT_IDENTITY_MODE={raw!r} is invalid; expected one of {AGENT_IDENTITY_MODES}")
    if mode == AGENT_IDENTITY_LEGACY:
        # Imported here: strict-only images ship this module without
        # deployment_mode. A missing module is an error, never a pass.
        from .deployment_mode import refuse_legacy_isolation
        refuse_legacy_isolation("MCC_AGENT_IDENTITY_MODE", mode, env)
    return mode


@dataclass(frozen=True)
class _Entry:
    credential_id: str
    tenant_id: str
    principal_id: str
    active: bool

    def resolution(self) -> "Resolution":
        if not self.active:
            return Resolution("AGENT_CREDENTIAL_REVOKED", None)
        return Resolution(None, AuthenticatedAgent(self.tenant_id, self.principal_id, self.credential_id))


class AgentCredentialRegistry:
    """Server-side credential -> (tenant, principal) resolution."""

    def __init__(self, entries: Optional[list] = None) -> None:
        self._by_hash: Dict[str, _Entry] = {}
        self._signers: Dict[str, tuple] = {}         # credential_id -> (entry, public key)
        ids, public_keys = set(), set()
        for i, raw in enumerate(entries or []):
            if not isinstance(raw, dict):
                raise AgentCredentialConfigError(f"agents[{i}] must be an object")
            proofs = set(raw) & _PROOFS
            unknown = set(raw) - _FIELDS - _PROOFS
            missing = _FIELDS - set(raw) | (set() if proofs else {"key_sha256"})
            if unknown or missing:
                raise AgentCredentialConfigError(
                    f"agents[{i}]: unknown fields {sorted(unknown)} / missing fields {sorted(missing)}")
            if len(proofs) != 1:
                raise AgentCredentialConfigError(
                    f"agents[{i}]: key_sha256 and public_key exclude each other; a signing "
                    "credential must not also work as a bearer key")
            for f in ("credential_id", "tenant_id", "principal_id"):
                v = raw[f]
                if not isinstance(v, str) or not v.strip() or v != v.strip():
                    raise AgentCredentialConfigError(f"agents[{i}].{f} must be a non-empty, unpadded string")
            if "key_sha256" in raw and (
                    not isinstance(raw["key_sha256"], str) or not _HEX64.fullmatch(raw["key_sha256"])):
                raise AgentCredentialConfigError(f"agents[{i}].key_sha256 must be 64 lowercase hex chars")
            if raw["status"] not in _STATUSES:
                raise AgentCredentialConfigError(f"agents[{i}].status must be one of {_STATUSES}")
            if raw.get("key_sha256") in self._by_hash:
                raise AgentCredentialConfigError(
                    f"agents[{i}]: duplicate key_sha256 (one key may identify exactly one principal)")
            if raw["credential_id"] in ids:
                raise AgentCredentialConfigError(f"agents[{i}]: duplicate credential_id")
            ids.add(raw["credential_id"])
            entry = _Entry(
                raw["credential_id"], raw["tenant_id"], raw["principal_id"], raw["status"] == "active")
            if "key_sha256" in raw:
                self._by_hash[raw["key_sha256"]] = entry
                continue
            public_key = _load_public_key(raw["public_key"], f"agents[{i}].public_key")
            if raw["public_key"] in public_keys:
                raise AgentCredentialConfigError(
                    f"agents[{i}]: duplicate public_key (one key may identify exactly one principal)")
            public_keys.add(raw["public_key"])
            self._signers[entry.credential_id] = (entry, public_key)
        # Indexes built once: the registry never changes after loading
        # (revocation on running services is the separate shared list). Every
        # per-request lookup below is O(1); before, several of them scanned
        # every entry (about 0.6 ms at 10k entries, about 60 ms at 1M).
        self._ids = frozenset(ids)
        self._tenant_principals = frozenset(
            (e.tenant_id, e.principal_id) for e in self._entries())
        tenants: Dict[str, set] = {}
        for e in self._entries():
            tenants.setdefault(e.principal_id, set()).add(e.tenant_id)
        self._multi_tenant_principals = tuple(sorted(p for p, t in tenants.items() if len(t) > 1))
        # Read-only from here on. A registry version is one object, complete
        # before the constructor returns (a refused entry raises and leaves no
        # object); a new signed version is a new object built at startup, never
        # an in-place edit that a concurrent request could see half-done.
        self._by_hash = MappingProxyType(self._by_hash)
        self._signers = MappingProxyType(self._signers)

    @classmethod
    def from_config(cls, config: Any) -> "AgentCredentialRegistry":
        if not isinstance(config, dict) or set(config) != {"agents"} or not isinstance(config["agents"], list):
            raise AgentCredentialConfigError('agent credential config must be {"agents": [...]}')
        return cls(config["agents"])

    @classmethod
    def from_key_map(cls, keys: Mapping[str, Any]) -> "AgentCredentialRegistry":
        """F1b convenience for in-process composition (examples, tests):
        ``{raw_key: (tenant_id, principal_id)}`` -> a registry holding only
        the keys' SHA-256 hashes. Same fail-closed validation as a file."""
        return cls([
            {"credential_id": f"cred-{i}", "tenant_id": t, "principal_id": p,
             "key_sha256": hash_agent_key(k), "status": "active"}
            for i, (k, (t, p)) in enumerate(sorted(keys.items()))])

    @classmethod
    def from_file(cls, path: str, env: Optional[Mapping[str, str]] = None) -> "AgentCredentialRegistry":
        """Load ``path``: a signed registry bundle when a provisioning key is
        configured (required in enforcement mode), see ``registry_bundle``."""
        from .registry_bundle import load_registry_document
        return freeze_if_large(cls.from_config(load_registry_document(path, kind="agents", env=env)))

    def __len__(self) -> int:
        return len(self._by_hash) + len(self._signers)

    def _entries(self) -> list:
        return [*self._by_hash.values(), *(entry for entry, _ in self._signers.values())]

    def has_signing_credentials(self) -> bool:
        return bool(self._signers)

    def has_credential(self, credential_id: str) -> bool:
        return isinstance(credential_id, str) and credential_id in self._ids

    def overlaps(self, other: "AgentCredentialRegistry") -> bool:
        """Whether both name the same credential id, principal or signing key."""
        def names(registry):
            return {("id", e.credential_id) for e in registry._entries()} \
                | {("principal", e.principal_id) for e in registry._entries()} \
                | {("key", key.public_bytes_raw()) for _, key in registry._signers.values()}
        return bool(names(self) & names(other))

    def active_bearer_credentials(self) -> list:
        return sorted(e.credential_id for e in self._by_hash.values() if e.active)

    def public_key(self, credential_id: str) -> Any:
        """The key a signing credential's requests verify with, or None."""
        return self._signers.get(credential_id, (None, None))[1]

    def resolve_credential_id(self, credential_id: str) -> "Resolution":
        """The agent of a signing credential. Only for a caller that has just
        verified a signature with :meth:`public_key`."""
        entry = self._signers.get(credential_id, (None, None))[0]
        return entry.resolution() if entry else Resolution("AGENT_CREDENTIAL_UNKNOWN", None)

    def principals_in_multiple_tenants(self) -> list:
        """F1b: principal ids registered in more than one tenant. Runtimes
        whose consensus evidence is bound to the actor but not the tenant
        (``main.py``) refuse to start with such a registry."""
        return list(self._multi_tenant_principals)

    def is_registered_principal(self, principal_id: Any, *, tenant_id: str) -> bool:
        """F1: whether ``principal_id`` is an agent identity of ``tenant_id``
        in this registry -- ANY status (a revoked agent is still an agent
        identity the shared tenant key must not assume). Never raises."""
        if not isinstance(principal_id, str) or not isinstance(tenant_id, str):
            return False
        return (tenant_id, principal_id) in self._tenant_principals

    def _entry_for_key(self, presented_key: str) -> Optional[_Entry]:
        """The entry whose stored SHA-256 matches the presented key: one dict
        lookup on the digest (exact match).

        Timing of the lookup depends only on the digest of the attacker's own
        input; it reveals nothing usable about the 256-bit preimage of any
        stored digest. The earlier loop over every stored digest was not
        constant-time in the registry size either; it only made every request
        O(n) (about 0.6 ms at 10k entries, about 60 ms at 1M)."""
        return self._by_hash.get(hash_agent_key(presented_key))

    def authenticate(self, presented_key: Any) -> "Resolution":
        """F1b: resolve a presented key to its registered (tenant, principal)
        WITHOUT an expected tenant -- for multi-tenant surfaces (the Pilot
        Execution API, main.py) where the credential itself names the
        tenant. Never raises; unknown/revoked keys are refusals."""
        if not isinstance(presented_key, str) or not presented_key:
            return Resolution("AGENT_CREDENTIAL_MISSING", None)
        entry = self._entry_for_key(presented_key)
        if entry is None:
            return Resolution("AGENT_CREDENTIAL_UNKNOWN", None)
        if not entry.active:
            return Resolution("AGENT_CREDENTIAL_REVOKED", None)
        return Resolution(None, AuthenticatedAgent(entry.tenant_id, entry.principal_id, entry.credential_id))

    def resolve(self, presented_key: Any, *, tenant_id: str) -> "Resolution":
        """Resolve a presented key for the mount's trusted ``tenant_id``.
        Never raises; an unknown, revoked or other-tenant key is a refusal."""
        if not isinstance(presented_key, str) or not presented_key:
            return Resolution("AGENT_CREDENTIAL_MISSING", None)
        entry = self._entry_for_key(presented_key)
        if entry is None:
            return Resolution("AGENT_CREDENTIAL_UNKNOWN", None)
        if not entry.active:
            return Resolution("AGENT_CREDENTIAL_REVOKED", None)
        if entry.tenant_id != tenant_id:
            return Resolution("AGENT_CREDENTIAL_WRONG_TENANT", None)
        return Resolution(None, AuthenticatedAgent(entry.tenant_id, entry.principal_id, entry.credential_id))


GC_FREEZE_MIN_ENTRIES = 10_000


def freeze_if_large(registry: "AgentCredentialRegistry") -> "AgentCredentialRegistry":
    """Exclude a large registry loaded at service startup from Python's cyclic
    garbage collector (``gc.freeze``). It lives as long as the process, and a
    full collection would otherwise walk all its objects: about 300 ms with
    1M entries, long enough to make Redis calls time out (and fail closed)
    under load. Only for the startup loading path, not for every registry
    object, because frozen objects are never collected."""
    if len(registry) >= GC_FREEZE_MIN_ENTRIES:
        import gc
        gc.collect()
        gc.freeze()
    return registry


@dataclass(frozen=True)
class Resolution:
    error: Optional[str]
    agent: Optional[AuthenticatedAgent]


def agent_identity_error(agent: Any, *, tenant_id: Any, actor: Any, mode: str) -> Optional[str]:
    """Why an identity-bound request may NOT proceed for ``actor`` in
    ``tenant_id``, or ``None``. Pure and total; never raises.

    ``agent`` must be the trusted :class:`AuthenticatedAgent` (never derived
    from ``actor`` or a mandate). In strict mode an absent agent is refused --
    it never falls back to trusting ``actor``."""
    if mode not in AGENT_IDENTITY_MODES:
        return f"AGENT_IDENTITY_MODE_INVALID: {mode!r}; fail-closed"
    if agent is None:
        if mode == AGENT_IDENTITY_LEGACY:
            return None
        return ("AGENT_IDENTITY_REQUIRED: no individually authenticated agent; "
                "a shared tenant credential cannot assert an actor")
    if not isinstance(agent, AuthenticatedAgent):
        return "AGENT_IDENTITY_INVALID: untrusted identity context; fail-closed"
    if agent.tenant_id != tenant_id:
        return "AGENT_TENANT_MISMATCH: authenticated agent belongs to another tenant"
    if agent.principal_id != actor:
        return "AGENT_PRINCIPAL_MISMATCH: authenticated agent is not the requested actor"
    return None


def evaluate_identity_error(agent: Any, *, tenant_id: Any, identities: Any, mode: str,
                            registry: Any = None) -> Optional[str]:
    """Why a decision request (``POST /evaluate``) may NOT be made for the
    named ``identities`` (the request's ``identity`` and ``actor_id``), or
    ``None``. Pure and total; never raises.

    ``/evaluate`` returns a SIGNED decision token whose subject/actor is the
    named identity, and its verdict depends on that identity's mandates, so
    naming an identity is an authority claim.

    * A registered credential (``agent``) may evaluate ONLY as itself: every
      named identity must equal its principal, in its tenant -- every mode.
    * F1b: in strict mode the mount's shared tenant/service key
      (``agent is None``) is refused for EVERY identity, registered or not.
      A service that needs decisions authenticates as its own registered
      principal; there is no caller-selected service identity. Only the
      explicit ``legacy-shared-key`` mode accepts it (no protection).
      (``registry`` is accepted for backward compatibility and ignored.)"""
    if mode not in AGENT_IDENTITY_MODES:
        return f"AGENT_IDENTITY_MODE_INVALID: {mode!r}; fail-closed"
    try:
        named = [i for i in identities if i is not None]
    except TypeError:
        return "AGENT_IDENTITY_INVALID: malformed identities; fail-closed"
    if agent is not None:
        if not isinstance(agent, AuthenticatedAgent):
            return "AGENT_IDENTITY_INVALID: untrusted identity context; fail-closed"
        if agent.tenant_id != tenant_id:
            return "AGENT_TENANT_MISMATCH: authenticated agent belongs to another tenant"
        if not named or any(i != agent.principal_id for i in named):
            return ("AGENT_PRINCIPAL_MISMATCH: a credential may obtain decisions only for "
                    "its own principal")
        return None
    if mode == AGENT_IDENTITY_LEGACY:
        return None
    return ("AGENT_IDENTITY_REQUIRED: the shared tenant/service credential cannot obtain "
            "decisions; authenticate as an individually registered principal")


def principal_binding_error(agent: Any, *, claimed: Any, mode: str) -> Optional[str]:
    """F1b: the generic runtime check -- why a request whose caller-supplied
    actor/identity field is ``claimed`` may NOT proceed for the
    authenticated ``agent``, or ``None``. Pure and total.

    ``claimed`` is never proof: it must EQUAL the authenticated principal
    (``None``/omitted claims are filled from the principal by the caller).
    Strict mode refuses an omitted agent; legacy mode accepts it."""
    if mode not in AGENT_IDENTITY_MODES:
        return f"AGENT_IDENTITY_MODE_INVALID: {mode!r}; fail-closed"
    if agent is None:
        if mode == AGENT_IDENTITY_LEGACY:
            return None
        return ("AGENT_IDENTITY_REQUIRED: no individually authenticated principal; "
                "a shared service credential cannot assert an actor")
    if not isinstance(agent, AuthenticatedAgent):
        return "AGENT_IDENTITY_INVALID: untrusted identity context; fail-closed"
    if claimed is not None and claimed != agent.principal_id:
        return "AGENT_PRINCIPAL_MISMATCH: authenticated principal is not the requested actor"
    return None
