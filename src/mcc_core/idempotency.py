"""Durable logical-operation idempotency.

Distinct from nonce replay protection. The nonce makes a *single decision
token* one-time; this registry makes a *logical operation* — identified by an
opaque key the coordinator binds to the exact (action, resource, canonical
payload_hash) triple — safe against duplicate external side effects, even
across different, separately-signed, separately-nonced tokens that share that
key. See ``docs/DURABLE_OPERATION_SAFETY.md``.

Durable identity is tenant-scoped (PR #105)
--------------------------------------------
Every operation this registry admits, tracks, or resolves is identified by
the PAIR ``(tenant_id, key)`` — never ``key`` alone. Two different tenants
using the identical raw ``key`` (``logical_operation_id``/``idempotency_key``)
are structurally independent: reserving, dispatching, executing, or
reconciling one can never observe, block, overwrite, or resolve the other's
record. ``tenant_id`` is mandatory on every method (no default; an omitted
value is a caller bug, not a silently-scoped default), matches the
authenticated tenant/security-domain identity the coordinator establishes
(see ``coordinator.py``), and is never inferred from ``key``, a binding, or
any caller-supplied payload.

State machine
-------------

    (absent)
        --reserve------------------> RESERVED           (pre-dispatch; TTL-bound)
    RESERVED
        --commit_dispatch----------> DISPATCH_OWNED      (durable; no TTL-based recovery)
        --release-------------------> (absent)           (only pre-dispatch; retry-eligible)
    DISPATCH_OWNED
        --mark_executed-------------> EXECUTED           (terminal; confirmed)
        --mark_unknown---------------> UNKNOWN            (durable; unresolved)
    UNKNOWN
        --resolve_unknown (positive external evidence)--> EXECUTED

EXECUTED and, short of independently verified positive evidence, UNKNOWN are
both terminal for the purpose of admitting a *new* dispatch attempt: neither
can be reserved again, and neither expires back into an admittable state
merely because time has passed (TTL is used ONLY for the pre-dispatch
``RESERVED`` state, to recover a reservation whose holder crashed before any
external call could possibly have been attempted — never for a state reached
after the durable dispatch boundary). Any TTL later applied to a terminal
record (``mark_executed`` accepts an optional ``ttl_seconds``) is a
retention/storage-GC decision an operator opts into explicitly — it is
never wired into ``reserve``'s admission logic, and by default no such TTL
is applied at all (the record persists). ``mark_unknown`` carries no such
knob at all: an unresolved operation is never eligible for GC-driven
expiry — only ``resolve_unknown`` (independently verified positive
evidence) may retire it.

Every state-mutating call after ``reserve`` is fenced by the opaque
``fence`` (generation) token ``reserve`` returns: a mutation only applies if
the record's current generation still matches the fence the caller was
issued. A stale caller — a crashed-then-recovered process replaying an old
attempt, or a second concurrent racer — can therefore never regress a newer
generation's state, mark someone else's operation executed, release it, or
overwrite its binding. Because the fence is issued for, and every mutation
is re-scoped to, the SAME ``(tenant_id, key)`` pair, a fence obtained for
``(tenant-a, op-123)`` is structurally meaningless against
``(tenant-b, op-123)``'s record — it addresses a different Redis key /
different in-memory dict entry entirely, not merely a different generation
of the same one. Reconciliation (``resolve_unknown``) is fenced the same
way, using the generation observed via ``get_state`` for that SAME tenant
scope, so it composes safely with a late-arriving legitimate completion of
the very same generation (exactly one of the two racing writers wins;
neither invokes any actuator) and can never resolve a different tenant's
operation.

Fail-closed: a registry that cannot give a definite answer denies the
reservation (``ReserveStatus.ERROR``), and ``get_state`` raises
:class:`IdempotencyBackendUnavailable` rather than returning ``None`` —
backend outage must never be interpreted as "operation not found" / "not
executed" / "safe to retry". ``idempotency_registry_from_env`` refuses to
silently fall back from Redis to in-memory in an enforcement deployment.

Legacy (pre-tenant-scoping) durable state
------------------------------------------
Before PR #105, ``RedisIdempotencyRegistry`` stored one record per raw
``key`` (``namespace + key``, no tenant dimension at all). PR #105 re-keys
storage to a tenant-scoped root. Silently treating "no record at the new
key" as "safe to admit" would let an operation that already reached
DISPATCH_OWNED/UNKNOWN/EXECUTED under the old scheme be dispatched a SECOND
time — a duplicate external side effect. This is closed structurally, not by
convention: ``RedisIdempotencyRegistry.reserve`` and ``get_state`` both check
for a legacy-format record under the same raw ``key`` FIRST; if one exists,
admission (``reserve``) and status (``get_state``) both fail closed with a
distinct, explicit signal (``ReserveStatus.LEGACY_UNMIGRATED`` /
:class:`IdempotencyBackendUnavailable`) rather than silently proceeding as if
nothing were there. There is no automatic ownership claim of a legacy record
by any tenant (a raw key alone proves nothing about which tenant it belongs
to) — an operator must run :func:`migrate_legacy_record` explicitly, after
establishing out-of-band which tenant actually owns that operation, before
it becomes admissible again under the new scheme. See
``docs/TENANT_SCOPED_DURABLE_IDENTITY.md``.

Keyspace disjointness (PR #105 remediation, Blocker 1)
--------------------------------------------------------
A legacy key is ``namespace + raw_key`` for an UNCONSTRAINED ``raw_key`` —
any string at all. Naively building the new tenant-scoped root by extending
``namespace`` (e.g. ``namespace + hash(tenant_id) + ':' + key``, or even
``namespace + "v2:" + ...``) is **not** structurally disjoint from the
legacy keyspace: since ``namespace`` is always a literal prefix of anything
built by extending it, an adversarial (or merely coincidental) legacy
``raw_key`` equal to whatever comes after ``namespace`` in the new scheme
makes the two keys byte-for-byte identical — no hash collision required.
Appending content is never safe, because ``namespace + X`` always has
``namespace`` as a prefix, for any ``X``.

The fix (``_derive_disjoint_root``): both the tenant-scoped root and the
migration-claim root are built by **replacing** ``namespace``'s own
guaranteed trailing ``':'`` with a distinguishing marker, rather than
appending after it. This makes the two roots diverge from the legacy root
at the exact character position of that trailing colon — a position that is
entirely FIXED by ``namespace`` itself (never reachable by a legacy
``raw_key``, which only ever supplies characters *after* the end of
``namespace``). Consequently, for literally every possible ``raw_key``,
``tenant_id``, and ``key``, ``legacy_key(raw_key) != scoped_key(tenant_id,
key)`` and ``legacy_key(raw_key) != claim_key(key)`` — provably, not just
empirically. See ``tests/test_idempotency.py``'s adversarial-alias
regression test, which reconstructs the exact former alias and proves it no
longer exists, against the Redis-backed path.
"""

from __future__ import annotations

import asyncio
import os
import time
import uuid
from dataclasses import dataclass
from enum import Enum
from typing import Any, Dict, Mapping, Optional, Tuple

DEFAULT_RESERVATION_TTL_SECONDS = 120
DEFAULT_OP_TIMEOUT_SECONDS = 0.5


class IdempotencyState(str, Enum):
    RESERVED = "RESERVED"              # admitted, pre-dispatch; TTL-bound crash recovery
    DISPATCH_OWNED = "DISPATCH_OWNED"  # durable dispatch commitment made; no TTL recovery
    UNKNOWN = "UNKNOWN"                # actuation outcome indeterminate; no TTL recovery
    EXECUTED = "EXECUTED"              # terminal; confirmed


class ReserveStatus(str, Enum):
    RESERVED = "RESERVED"                    # this caller won the reservation; proceed
    DUPLICATE_INFLIGHT = "DUPLICATE_INFLIGHT"  # RESERVED or DISPATCH_OWNED held by another
    DUPLICATE_UNKNOWN = "DUPLICATE_UNKNOWN"    # existing op UNKNOWN; needs reconciliation, not retry
    DUPLICATE_EXECUTED = "DUPLICATE_EXECUTED"  # operation already completed
    BINDING_CONFLICT = "BINDING_CONFLICT"      # same key, different action/resource/payload
    LEGACY_UNMIGRATED = "LEGACY_UNMIGRATED"    # pre-tenant-scoping record exists; migration required
    ERROR = "ERROR"                            # indeterminate -> fail closed

    @property
    def ok(self) -> bool:  # pragma: no cover - convenience mirror of ReserveResult.ok
        return self == ReserveStatus.RESERVED


@dataclass(frozen=True)
class ReserveResult:
    status: ReserveStatus
    reason: str
    binding: Optional[str] = None  # binding recorded by the holder, if known
    fence: Optional[str] = None    # generation fence; set only when status == RESERVED

    @property
    def ok(self) -> bool:
        """May this caller proceed toward dispatch?"""
        return self.status == ReserveStatus.RESERVED


class ReconcileStatus(str, Enum):
    RESOLVED = "RESOLVED"                  # UNKNOWN/DISPATCH_OWNED -> EXECUTED applied
    ALREADY_EXECUTED = "ALREADY_EXECUTED"  # a racing writer (or earlier run) already resolved it
    NOT_PENDING = "NOT_PENDING"            # current state isn't UNKNOWN or DISPATCH_OWNED (e.g. still RESERVED)
    STALE_GENERATION = "STALE_GENERATION"  # the observed generation no longer holds the record
    NOT_FOUND = "NOT_FOUND"                # no record at all for this key
    ERROR = "ERROR"                        # indeterminate -> fail closed, no state change


@dataclass(frozen=True)
class ReconcileResult:
    status: ReconcileStatus
    reason: str

    @property
    def resolved(self) -> bool:
        return self.status == ReconcileStatus.RESOLVED


class MigrationStatus(str, Enum):
    """Outcome of one :func:`migrate_legacy_record` attempt (PR #105
    remediation, Blocker 3). Distinct from :class:`ReserveStatus` /
    :class:`ReconcileStatus` -- migration is a separate, explicit,
    operator-invoked lifecycle, never reachable from the hot admission
    path."""

    MIGRATED = "MIGRATED"                  # legacy record moved into the tenant scope by THIS call
    ALREADY_MIGRATED = "ALREADY_MIGRATED"  # idempotent: already claimed/migrated (by this tenant, or an equivalent record already present)
    ABSENT = "ABSENT"                      # no legacy record exists; nothing to migrate; never creates anything
    CONFLICT = "CONFLICT"                  # refused: claimed by a different tenant, or target already holds different durable state
    INVALID_INPUT = "INVALID_INPUT"        # tenant_id/key failed validation; fail-closed, ZERO Redis calls made
    ERROR = "ERROR"                        # backend failure or inconsistent state; fail-closed, no partial mutation

    @property
    def ok(self) -> bool:
        return self in (MigrationStatus.MIGRATED, MigrationStatus.ALREADY_MIGRATED, MigrationStatus.ABSENT)


@dataclass(frozen=True)
class MigrationResult:
    status: MigrationStatus
    reason: str

    @property
    def ok(self) -> bool:
        """True for every outcome that leaves the system in a safe,
        consistent state (including the no-op ABSENT/ALREADY_MIGRATED
        cases) -- False for CONFLICT/INVALID_INPUT/ERROR, which the
        caller must not treat as a completed migration."""
        return self.status.ok


@dataclass(frozen=True)
class StateRecord:
    """A durable-state snapshot. ``get_state`` never mutates anything."""

    state: IdempotencyState
    generation: str
    binding: str
    result_ref: Optional[str] = None


class IdempotencyBackendUnavailable(Exception):
    """Raised by ``get_state`` when the backend cannot answer -- including
    when a legacy (pre-tenant-scoping) record is found and migration has not
    yet resolved it. Callers MUST NOT treat this as "not found" / "not
    executed" / "safe to retry" — it is a distinct, explicit
    UNAVAILABLE/INDETERMINATE signal."""


def _derive_disjoint_root(namespace: str, marker: str) -> str:
    """Build a Redis key root that can NEVER be produced by ``namespace +
    <any raw key>`` for ANY possible raw key (PR #105 remediation,
    Blocker 1 -- see the module docstring's "Keyspace disjointness"
    section).

    ``namespace`` is required to end with ``':'`` (``RedisIdempotencyRegistry
    .__init__`` normalizes this). Replacing that trailing colon with
    ``marker + ':'`` -- rather than appending after it -- makes the two
    roots diverge at that exact, fixed character position: index
    ``len(namespace) - 1`` is ``':'`` in every legacy key (it belongs to
    ``namespace`` itself, never to the caller-supplied raw key that follows
    it), and is the first character of ``marker`` in the derived root. No
    raw key, tenant_id, or key can ever reach back and change that already
    fixed position, so the two key families are provably disjoint --
    structurally, not merely empirically."""
    assert namespace.endswith(":"), "namespace must end with ':' (normalized by __init__)"
    return namespace[:-1] + marker + ":"


def _require_tenant_id(tenant_id: Any) -> None:
    if not isinstance(tenant_id, str) or not tenant_id.strip():
        raise ValueError(
            "tenant_id must be a non-empty, non-whitespace string -- durable "
            "identity is mandatorily tenant-scoped (PR #105); it is never "
            "inferred or defaulted"
        )


def _encode(state: IdempotencyState, generation: str, binding: str, result_ref: str = "") -> str:
    return f"{state.value}|{generation}|{binding}|{result_ref}"


def _decode(raw: str) -> Tuple[Optional[IdempotencyState], str, str, Optional[str]]:
    parts = raw.split("|", 3)
    if len(parts) != 4:
        return None, "", "", None
    head, generation, binding, result_ref = parts
    try:
        state = IdempotencyState(head)
    except ValueError:
        return None, generation, binding, (result_ref or None)
    return state, generation, binding, (result_ref or None)


class InMemoryIdempotencyRegistry:
    """Single-process idempotency (dev / tests). Atomic by virtue of running
    its whole critical section without awaiting.

    NOT durable: this dict lives in one process's memory. A restart, or a
    second process, sees no record at all — it does not, and must not,
    stand in for a shared/durable backend in an enforcement deployment (see
    ``deployment_mode.is_enforcement_mode``, which refuses in-memory
    registries there). Its purpose here is local development and the
    single-process test suite. Because nothing survives a restart, there is
    no "legacy unscoped record" concept here — that is exclusively a
    durable-backend (Redis) migration concern; see the module docstring.

    Keyed by the tuple ``(tenant_id, key)`` — an exact-value Python tuple
    comparison, never a concatenated/encoded string, so there is no possible
    collision between e.g. tenant ``"a"``/key ``"b:c"`` and tenant ``"a:b"``/
    key ``"c"``.
    """

    #: A new instance knows nothing about earlier dispatches. The coordinator
    #: restores them from the audit chain before it admits anything.
    volatile = True

    def __init__(self) -> None:
        self._store: Dict[Tuple[str, str], Tuple[str, Optional[float]]] = {}

    def restore(self, key: str, *, tenant_id: str, binding: str, executed: bool) -> None:
        """Re-establish a dispatch known from the audit chain. Never downgrades
        or replaces a record that is already here."""
        state = IdempotencyState.EXECUTED if executed else IdempotencyState.UNKNOWN
        self._store.setdefault(
            (tenant_id, key), (_encode(state, uuid.uuid4().hex, binding), None))

    def _live(self, scoped_key: Tuple[str, str], now: float) -> Optional[str]:
        entry = self._store.get(scoped_key)
        if entry is None:
            return None
        encoded, expires_at = entry
        if expires_at is not None and expires_at <= now:
            self._store.pop(scoped_key, None)
            return None
        return encoded

    async def reserve(
        self,
        key: str,
        *,
        tenant_id: str,
        binding: str = "",
        ttl_seconds: int = DEFAULT_RESERVATION_TTL_SECONDS,
    ) -> ReserveResult:
        if not key or not isinstance(key, str):
            return ReserveResult(ReserveStatus.ERROR, "invalid idempotency key")
        if not isinstance(tenant_id, str) or not tenant_id.strip():
            return ReserveResult(ReserveStatus.ERROR, "invalid tenant_id")
        scoped_key = (tenant_id, key)
        now = time.monotonic()
        encoded = self._live(scoped_key, now)
        if encoded is None:
            generation = uuid.uuid4().hex
            self._store[scoped_key] = (
                _encode(IdempotencyState.RESERVED, generation, binding), now + ttl_seconds,
            )
            return ReserveResult(ReserveStatus.RESERVED, "reserved", binding, fence=generation)
        state, generation, held_binding, _ = _decode(encoded)
        if held_binding != binding:
            return ReserveResult(ReserveStatus.BINDING_CONFLICT, "logical operation bound to a different "
                                  "action/resource/payload", held_binding)
        if state == IdempotencyState.EXECUTED:
            return ReserveResult(ReserveStatus.DUPLICATE_EXECUTED, "operation already executed", held_binding)
        if state == IdempotencyState.UNKNOWN:
            return ReserveResult(ReserveStatus.DUPLICATE_UNKNOWN,
                                  "operation outcome UNKNOWN; requires reconciliation, not retry", held_binding)
        return ReserveResult(ReserveStatus.DUPLICATE_INFLIGHT, "operation already reserved", held_binding)

    async def commit_dispatch(self, key: str, *, tenant_id: str, fence: str) -> bool:
        if not isinstance(tenant_id, str) or not tenant_id.strip():
            return False
        scoped_key = (tenant_id, key)
        now = time.monotonic()
        encoded = self._live(scoped_key, now)
        if encoded is None:
            return False
        state, generation, binding, _ = _decode(encoded)
        if state != IdempotencyState.RESERVED or generation != fence:
            return False
        self._store[scoped_key] = (_encode(IdempotencyState.DISPATCH_OWNED, generation, binding), None)
        return True

    async def mark_executed(
        self, key: str, *, tenant_id: str, fence: str, binding: str = "", result_ref: Optional[str] = None,
    ) -> bool:
        """Terminal, unconditional, permanent: EXECUTED is never written
        with an expiry (Round 18 — a terminal record must never silently
        reopen through TTL semantics; retention/archival, if ever needed,
        must be a separate, explicit, out-of-band operation, never a
        parameter of this call)."""
        if not isinstance(tenant_id, str) or not tenant_id.strip():
            return False
        scoped_key = (tenant_id, key)
        now = time.monotonic()
        encoded = self._live(scoped_key, now)
        if encoded is None:
            return False
        state, generation, held_binding, _ = _decode(encoded)
        if state != IdempotencyState.DISPATCH_OWNED or generation != fence:
            return False
        self._store[scoped_key] = (
            _encode(IdempotencyState.EXECUTED, generation, held_binding, result_ref or ""), None,
        )
        return True

    async def mark_unknown(self, key: str, *, tenant_id: str, fence: str) -> bool:
        if not isinstance(tenant_id, str) or not tenant_id.strip():
            return False
        scoped_key = (tenant_id, key)
        now = time.monotonic()
        encoded = self._live(scoped_key, now)
        if encoded is None:
            return False
        state, generation, binding, _ = _decode(encoded)
        if state != IdempotencyState.DISPATCH_OWNED or generation != fence:
            return False
        self._store[scoped_key] = (_encode(IdempotencyState.UNKNOWN, generation, binding), None)
        return True

    async def release(self, key: str, *, tenant_id: str, fence: str) -> bool:
        """Free the key for a legitimate retry. Only valid pre-dispatch
        (state RESERVED): once dispatch ownership has been committed, the
        operation can never be released back to an admittable state — see
        ``mark_unknown``."""
        if not isinstance(tenant_id, str) or not tenant_id.strip():
            return False
        scoped_key = (tenant_id, key)
        now = time.monotonic()
        encoded = self._live(scoped_key, now)
        if encoded is None:
            return True  # already gone
        state, generation, _binding, _ = _decode(encoded)
        if state != IdempotencyState.RESERVED or generation != fence:
            return False
        self._store.pop(scoped_key, None)
        return True

    async def resolve_unknown(
        self, key: str, *, tenant_id: str, expected_generation: str, result_ref: Optional[str] = None,
    ) -> ReconcileResult:
        """Fenced CAS: ``UNKNOWN`` OR ``DISPATCH_OWNED`` -> ``EXECUTED``,
        given independently verified positive external evidence (the
        CALLER is responsible for that verification -- this only performs
        the state transition, scoped to the SAME ``(tenant_id, key)`` pair
        the evidence was observed for; it is structurally incapable of
        resolving a different tenant's record for the same raw ``key``,
        since that is a different dict entry entirely). Accepting
        ``DISPATCH_OWNED`` as a source state too (Round 18) closes the gap
        where a crash after durable dispatch commitment but before
        ``mark_unknown``/``mark_executed`` ever ran would otherwise strand
        the operation with no reconciliation path at all. Absence of
        positive evidence never reaches this far (the caller simply does
        not call this); this method itself has no "not found -> proceed
        anyway" branch."""
        if not isinstance(tenant_id, str) or not tenant_id.strip():
            return ReconcileResult(ReconcileStatus.ERROR, "invalid tenant_id")
        scoped_key = (tenant_id, key)
        now = time.monotonic()
        encoded = self._live(scoped_key, now)
        if encoded is None:
            return ReconcileResult(ReconcileStatus.NOT_FOUND, "no record for this key")
        state, generation, binding, _ = _decode(encoded)
        if generation != expected_generation:
            return ReconcileResult(ReconcileStatus.STALE_GENERATION,
                                    "observed generation no longer holds this record")
        if state == IdempotencyState.EXECUTED:
            return ReconcileResult(ReconcileStatus.ALREADY_EXECUTED, "already resolved (racing writer won)")
        if state not in (IdempotencyState.UNKNOWN, IdempotencyState.DISPATCH_OWNED):
            return ReconcileResult(ReconcileStatus.NOT_PENDING, f"current state is {state.value if state else '?'}")
        self._store[scoped_key] = (_encode(IdempotencyState.EXECUTED, generation, binding, result_ref or ""), None)
        return ReconcileResult(ReconcileStatus.RESOLVED, "positive external evidence confirmed execution")

    async def get_state(self, key: str, *, tenant_id: str) -> Optional[StateRecord]:
        _require_tenant_id(tenant_id)
        encoded = self._live((tenant_id, key), time.monotonic())
        if encoded is None:
            return None
        state, generation, binding, result_ref = _decode(encoded)
        if state is None:
            return None
        return StateRecord(state=state, generation=generation, binding=binding, result_ref=result_ref)


_RESERVE_LUA = """
-- KEYS[1] = tenant-scoped key, KEYS[2] = legacy (pre-tenant-scoping) key
local legacy = redis.call('GET', KEYS[2])
if legacy then
    return {'LEGACY_UNMIGRATED', '', ''}
end
local cur = redis.call('GET', KEYS[1])
if not cur then
    local gen = ARGV[3]
    local val = 'RESERVED|' .. gen .. '|' .. ARGV[1] .. '|'
    redis.call('SET', KEYS[1], val, 'EX', ARGV[2])
    return {'RESERVED', gen}
end
local state, gen, binding = cur:match('^([^|]*)|([^|]*)|([^|]*)|')
if binding ~= ARGV[1] then
    return {'BINDING_CONFLICT', gen, binding}
end
if state == 'EXECUTED' then
    return {'DUPLICATE_EXECUTED', gen}
end
if state == 'UNKNOWN' then
    return {'DUPLICATE_UNKNOWN', gen}
end
return {'DUPLICATE_INFLIGHT', gen}
"""

_COMMIT_DISPATCH_LUA = """
local cur = redis.call('GET', KEYS[1])
if not cur then return 0 end
local state, gen, binding = cur:match('^([^|]*)|([^|]*)|([^|]*)|')
if state ~= 'RESERVED' or gen ~= ARGV[1] then return 0 end
redis.call('SET', KEYS[1], 'DISPATCH_OWNED|' .. gen .. '|' .. binding .. '|')
return 1
"""

_MARK_EXECUTED_LUA = """
local cur = redis.call('GET', KEYS[1])
if not cur then return 0 end
local state, gen, binding = cur:match('^([^|]*)|([^|]*)|([^|]*)|')
if state ~= 'DISPATCH_OWNED' or gen ~= ARGV[1] then return 0 end
local val = 'EXECUTED|' .. gen .. '|' .. binding .. '|' .. ARGV[2]
redis.call('SET', KEYS[1], val)
return 1
"""

_MARK_UNKNOWN_LUA = """
local cur = redis.call('GET', KEYS[1])
if not cur then return 0 end
local state, gen, binding = cur:match('^([^|]*)|([^|]*)|([^|]*)|')
if state ~= 'DISPATCH_OWNED' or gen ~= ARGV[1] then return 0 end
redis.call('SET', KEYS[1], 'UNKNOWN|' .. gen .. '|' .. binding .. '|')
return 1
"""

_RELEASE_LUA = """
local cur = redis.call('GET', KEYS[1])
if not cur then return 1 end
local state, gen = cur:match('^([^|]*)|([^|]*)|')
if state ~= 'RESERVED' or gen ~= ARGV[1] then return 0 end
redis.call('DEL', KEYS[1])
return 1
"""

_RESOLVE_UNKNOWN_LUA = """
local cur = redis.call('GET', KEYS[1])
if not cur then return {'NOT_FOUND', ''} end
local state, gen, binding = cur:match('^([^|]*)|([^|]*)|([^|]*)|')
if gen ~= ARGV[1] then return {'STALE_GENERATION', state} end
if state == 'EXECUTED' then return {'ALREADY_EXECUTED', state} end
if state ~= 'UNKNOWN' and state ~= 'DISPATCH_OWNED' then return {'NOT_PENDING', state} end
redis.call('SET', KEYS[1], 'EXECUTED|' .. gen .. '|' .. binding .. '|' .. ARGV[2])
return {'RESOLVED', 'EXECUTED'}
"""


_MIGRATE_LEGACY_LUA = """
-- KEYS[1] = legacy key, KEYS[2] = tenant-scoped target key,
-- KEYS[3] = migration claim key (one claim slot per raw legacy key --
--           NOT tenant-scoped itself, since at most one tenant may ever
--           claim a given legacy record).
-- ARGV[1] = requesting tenant_id, ARGV[2] = "1"/"0" delete_legacy flag
--
-- Single atomic operation (PR #105 remediation, Blocker 3): the claim
-- check, the legacy/target reads, the copy, the claim write, and the
-- optional legacy delete all happen in ONE Redis Lua execution -- there is
-- no window in which two concurrent callers can both observe "unclaimed"
-- and both copy the same legacy record into two different tenant scopes.
local claim = redis.call('GET', KEYS[3])
if claim then
    if claim ~= ARGV[1] then
        return {'CONFLICT', 'legacy record already claimed by a different tenant'}
    end
    -- Same tenant re-invoking an already-completed migration: idempotent.
    local existing = redis.call('GET', KEYS[2])
    if existing then
        return {'ALREADY_MIGRATED', existing}
    end
    return {'ERROR', 'migration claim exists for this tenant but the scoped record is missing'}
end

local legacy = redis.call('GET', KEYS[1])
if not legacy then
    local existing = redis.call('GET', KEYS[2])
    if existing then
        return {'ALREADY_MIGRATED', existing}
    end
    return {'ABSENT', ''}
end

local existing = redis.call('GET', KEYS[2])
if existing then
    if existing == legacy then
        -- Exact idempotent equivalence: safe to claim (and optionally
        -- drop the now-redundant legacy copy), never merge/overwrite.
        redis.call('SET', KEYS[3], ARGV[1])
        if ARGV[2] == '1' then
            redis.call('DEL', KEYS[1])
        end
        return {'ALREADY_MIGRATED', existing}
    end
    return {'CONFLICT', 'target tenant-scoped record already holds different durable state; refusing to overwrite'}
end

redis.call('SET', KEYS[2], legacy)
redis.call('SET', KEYS[3], ARGV[1])
if ARGV[2] == '1' then
    redis.call('DEL', KEYS[1])
end
return {'MIGRATED', legacy}
"""


class RedisIdempotencyRegistry:
    """Durable, multi-instance idempotency backed by Redis.

    The atomic moment that matters — winning the first reservation — is a
    single Lua script (``_RESERVE_LUA``): exactly one concurrent caller
    creates the key. Every subsequent state mutation
    (``commit_dispatch``/``mark_executed``/``mark_unknown``/``release``/
    ``resolve_unknown``) is likewise one atomic Lua script performing a
    compare-and-swap on both the current state AND the caller's fence
    (generation) token, so a stale or concurrent caller can never clobber a
    newer generation's state. ``DISPATCH_OWNED``/``UNKNOWN``/``EXECUTED`` are
    written with no TTL (``SET`` without ``EX``, which also clears the
    ``RESERVED`` reservation TTL) — they survive a restart and are never
    recovered into an admittable state by expiry; only the pre-dispatch
    ``RESERVED`` state carries a TTL, and only that TTL feeds ``reserve``'s
    admission logic.

    Fail-closed: any Redis error or timeout yields ``ReserveStatus.ERROR`` /
    ``False`` / :class:`IdempotencyBackendUnavailable`, never a value that
    could be mistaken for "not found" or "safe to retry".

    Keys are tenant-scoped (PR #105): ``scoped_root + hash(tenant_id) + ':'
    + key``. ``hash(tenant_id)`` is a fixed-length (32 hex char)
    ``redis_keys.hash_component`` digest, so the tenant/key boundary is
    always unambiguous regardless of what characters either contains --
    there is no concatenation format a crafted ``tenant_id`` or ``key``
    could exploit to alias a different tenant's key. ``scoped_root`` is
    itself derived from ``namespace`` so that it can NEVER be produced by
    ``namespace + <any raw legacy key>`` (see ``_derive_disjoint_root`` and
    the module docstring's "Keyspace disjointness" section -- PR #105
    remediation, Blocker 1). See the module docstring for the legacy
    (pre-scoping) migration story.
    """

    def __init__(
        self,
        redis_client: Any,
        *,
        namespace: str = "mcc:idem:",
        op_timeout_seconds: float = DEFAULT_OP_TIMEOUT_SECONDS,
    ) -> None:
        self._redis = redis_client
        self._namespace = namespace if namespace.endswith(":") else namespace + ":"
        # PR #105 remediation (Blocker 1): structurally disjoint from the
        # legacy keyspace (`self._namespace + <any raw key>`) for every
        # possible raw key -- see `_derive_disjoint_root`.
        self._scoped_root = _derive_disjoint_root(self._namespace, "~scope-v2")
        self._claim_root = _derive_disjoint_root(self._namespace, "~migrate-claim")
        self._op_timeout = op_timeout_seconds

    @classmethod
    def from_url(cls, url: str, **kwargs: Any) -> "RedisIdempotencyRegistry":
        import redis.asyncio as redis

        op_timeout = kwargs.get("op_timeout_seconds", DEFAULT_OP_TIMEOUT_SECONDS)
        client = redis.from_url(
            url,
            socket_timeout=op_timeout,
            socket_connect_timeout=kwargs.pop("connect_timeout_seconds", 1.0),
            decode_responses=True,
        )
        return cls(client, **kwargs)

    def _key(self, tenant_id: str, key: str) -> str:
        from . import redis_keys

        return self._scoped_root + redis_keys.hash_component(tenant_id) + ":" + key

    def _legacy_key(self, key: str) -> str:
        """The pre-PR-105 unscoped key format. Read-only from every method
        on this class except :func:`migrate_legacy_record` (which may
        delete it, and only it)."""
        return self._namespace + key

    def _claim_key(self, key: str) -> str:
        """Per-legacy-key migration claim marker (PR #105 remediation,
        Blocker 3) -- exactly one claim slot per raw legacy key (not
        tenant-scoped itself), since at most one tenant may ever claim a
        given legacy record. Written only by :func:`migrate_legacy_record`;
        never consulted by ``reserve``/``get_state``."""
        return self._claim_root + key

    async def _call(self, coro):
        return await asyncio.wait_for(coro, timeout=self._op_timeout)

    @staticmethod
    def _text(value: Any) -> str:
        if isinstance(value, bytes):
            return value.decode("utf-8", "replace")
        return "" if value is None else str(value)

    async def reserve(
        self,
        key: str,
        *,
        tenant_id: str,
        binding: str = "",
        ttl_seconds: int = DEFAULT_RESERVATION_TTL_SECONDS,
    ) -> ReserveResult:
        if not key or not isinstance(key, str):
            return ReserveResult(ReserveStatus.ERROR, "invalid idempotency key")
        if not isinstance(tenant_id, str) or not tenant_id.strip():
            return ReserveResult(ReserveStatus.ERROR, "invalid tenant_id")
        if "|" in binding:
            return ReserveResult(ReserveStatus.ERROR, "invalid binding: must not contain '|'")
        generation = uuid.uuid4().hex
        try:
            res = await self._call(self._redis.eval(
                _RESERVE_LUA, 2, self._key(tenant_id, key), self._legacy_key(key),
                binding, str(int(ttl_seconds)), generation,
            ))
        except Exception:
            return ReserveResult(ReserveStatus.ERROR, "idempotency registry unavailable; fail-closed")
        try:
            status = ReserveStatus(self._text(res[0]))
        except (IndexError, ValueError):
            return ReserveResult(ReserveStatus.ERROR, "malformed registry response; fail-closed")
        if status == ReserveStatus.RESERVED:
            return ReserveResult(ReserveStatus.RESERVED, "reserved", binding, fence=generation)
        if status == ReserveStatus.LEGACY_UNMIGRATED:
            return ReserveResult(
                status,
                "a pre-tenant-scoping durable record exists for this logical_operation_id; "
                "ownership cannot be established automatically -- run the explicit migration "
                "(migrate_legacy_record) after verifying the owning tenant out-of-band; "
                "fail-closed",
            )
        held_generation = self._text(res[1]) if len(res) > 1 else None
        held_binding = self._text(res[2]) if len(res) > 2 else None
        if status == ReserveStatus.BINDING_CONFLICT:
            return ReserveResult(status, "logical operation bound to a different action/resource/payload",
                                  held_binding)
        if status == ReserveStatus.DUPLICATE_EXECUTED:
            return ReserveResult(status, "operation already executed", binding)
        if status == ReserveStatus.DUPLICATE_UNKNOWN:
            return ReserveResult(status, "operation outcome UNKNOWN; requires reconciliation, not retry", binding)
        return ReserveResult(ReserveStatus.DUPLICATE_INFLIGHT, "operation already reserved", binding)

    async def commit_dispatch(self, key: str, *, tenant_id: str, fence: str) -> bool:
        if not isinstance(tenant_id, str) or not tenant_id.strip():
            return False
        try:
            res = await self._call(
                self._redis.eval(_COMMIT_DISPATCH_LUA, 1, self._key(tenant_id, key), fence)
            )
            return int(res) == 1
        except Exception:
            return False

    async def mark_executed(
        self, key: str, *, tenant_id: str, fence: str, binding: str = "", result_ref: Optional[str] = None,
    ) -> bool:
        """Terminal, unconditional, permanent — see the in-memory
        registry's identical docstring; no TTL is ever applied here."""
        if not isinstance(tenant_id, str) or not tenant_id.strip():
            return False
        try:
            res = await self._call(self._redis.eval(
                _MARK_EXECUTED_LUA, 1, self._key(tenant_id, key), fence, result_ref or "",
            ))
            return int(res) == 1
        except Exception:
            return False

    async def mark_unknown(self, key: str, *, tenant_id: str, fence: str) -> bool:
        if not isinstance(tenant_id, str) or not tenant_id.strip():
            return False
        try:
            res = await self._call(
                self._redis.eval(_MARK_UNKNOWN_LUA, 1, self._key(tenant_id, key), fence)
            )
            return int(res) == 1
        except Exception:
            return False

    async def release(self, key: str, *, tenant_id: str, fence: str) -> bool:
        if not isinstance(tenant_id, str) or not tenant_id.strip():
            return False
        try:
            res = await self._call(
                self._redis.eval(_RELEASE_LUA, 1, self._key(tenant_id, key), fence)
            )
            return int(res) == 1
        except Exception:
            return False

    async def resolve_unknown(
        self, key: str, *, tenant_id: str, expected_generation: str, result_ref: Optional[str] = None,
    ) -> ReconcileResult:
        if not isinstance(tenant_id, str) or not tenant_id.strip():
            return ReconcileResult(ReconcileStatus.ERROR, "invalid tenant_id")
        try:
            res = await self._call(self._redis.eval(
                _RESOLVE_UNKNOWN_LUA, 1, self._key(tenant_id, key), expected_generation, result_ref or "",
            ))
        except Exception:
            return ReconcileResult(ReconcileStatus.ERROR, "idempotency registry unavailable; fail-closed")
        try:
            status = ReconcileStatus(self._text(res[0]))
        except (IndexError, ValueError):
            return ReconcileResult(ReconcileStatus.ERROR, "malformed registry response; fail-closed")
        return ReconcileResult(status, status.value.lower().replace("_", " "))

    async def get_state(self, key: str, *, tenant_id: str) -> Optional[StateRecord]:
        _require_tenant_id(tenant_id)
        try:
            current = await self._call(self._redis.get(self._key(tenant_id, key)))
        except Exception as exc:
            raise IdempotencyBackendUnavailable(f"idempotency backend unavailable: {exc!r}") from exc
        if current is None:
            # Section 11: a legacy (pre-tenant-scoping) record for this raw
            # key must never be silently treated as "not found" -- that
            # would let a status caller (or, transitively, an admission
            # decision downstream of it) conclude "safe to retry" for an
            # operation that may already be DISPATCH_OWNED/UNKNOWN/EXECUTED
            # under the old scheme.
            try:
                legacy = await self._call(self._redis.get(self._legacy_key(key)))
            except Exception as exc:
                raise IdempotencyBackendUnavailable(f"idempotency backend unavailable: {exc!r}") from exc
            if legacy is not None:
                raise IdempotencyBackendUnavailable(
                    f"a pre-tenant-scoping legacy durable record exists for key {key!r}; "
                    "migration required before status can be determined for this tenant"
                )
            return None
        state, generation, binding, result_ref = _decode(self._text(current))
        if state is None:
            raise IdempotencyBackendUnavailable(f"malformed idempotency record for {key!r}")
        return StateRecord(state=state, generation=generation, binding=binding, result_ref=result_ref)


async def migrate_legacy_record(
    registry: "RedisIdempotencyRegistry", *, tenant_id: str, key: str, delete_legacy: bool = True,
) -> MigrationResult:
    """Explicit, operator-invoked migration of ONE pre-PR-105 legacy record
    into the new tenant-scoped namespace.

    This is deliberately NOT automatic and NOT called from ``reserve``/
    ``get_state`` -- a raw ``key`` alone proves nothing about which tenant
    legitimately owns it (Section 11: "no automatic ownership claim based
    only on binding"). An operator must independently verify, out-of-band
    (e.g. from the original request logs, the audit chain, or a
    pre-migration inventory), which tenant actually issued the operation
    before calling this.

    PR #105 remediation (Blockers 2/3):

    * **Input validation happens FIRST, before any Redis call.** An invalid
      ``tenant_id`` (not a non-empty, non-whitespace string) or ``key`` (not
      a non-empty string) returns :attr:`MigrationStatus.INVALID_INPUT`
      immediately -- zero reads, zero writes, zero deletes. The legacy
      record is left completely untouched.
    * **The migration itself is ONE atomic Redis operation** (a single Lua
      script, ``_MIGRATE_LEGACY_LUA``) -- there is no read-then-write
      window in which two concurrent migrations (e.g. for two different
      tenants) could both observe the legacy record before either claims
      it. A per-legacy-key "claim" marker (``registry._claim_key(key)``,
      itself structurally disjoint from both the legacy and tenant-scoped
      keyspaces) ensures at most ONE tenant may ever successfully migrate a
      given legacy record; every subsequent attempt -- by the same tenant,
      idempotently, or by a different tenant, as a refusal -- observes that
      claim atomically:

      - no legacy record exists -> :attr:`MigrationStatus.ABSENT` (or
        :attr:`MigrationStatus.ALREADY_MIGRATED` if the target scoped
        record already exists) -- never creates anything;
      - legacy exists, target scoped key absent -> copied into the target,
        claimed, and (if ``delete_legacy``) the legacy key is deleted, ALL
        within the same atomic script -> :attr:`MigrationStatus.MIGRATED`;
      - legacy exists, target already holds the IDENTICAL encoded record ->
        treated as safe idempotent equivalence (claimed, optionally
        deletes the now-redundant legacy copy) ->
        :attr:`MigrationStatus.ALREADY_MIGRATED`;
      - legacy exists, target already holds a DIFFERENT durable record ->
        refused, the legacy record is left exactly as it was, nothing is
        overwritten or merged -> :attr:`MigrationStatus.CONFLICT`;
      - the legacy record is already claimed by a DIFFERENT tenant ->
        refused before touching either key ->
        :attr:`MigrationStatus.CONFLICT`;
      - a backend failure at any point -> :attr:`MigrationStatus.ERROR`,
        fail-closed; since the whole operation is one atomic script, there
        is no state in which the legacy record has disappeared but the
        scoped target was not durably written (or vice versa).

    Returns a :class:`MigrationResult`; see :attr:`MigrationResult.ok` for
    "did this leave the system in a safe, no-action-needed-by-the-caller
    state" (``MIGRATED``/``ALREADY_MIGRATED``/``ABSENT`` all count;
    ``CONFLICT``/``INVALID_INPUT``/``ERROR`` do not).
    """
    if not isinstance(tenant_id, str) or not tenant_id.strip():
        return MigrationResult(MigrationStatus.INVALID_INPUT,
                                "invalid tenant_id (must be a non-empty, non-whitespace string); "
                                "zero Redis calls made, legacy record untouched")
    if not isinstance(key, str) or not key:
        return MigrationResult(MigrationStatus.INVALID_INPUT,
                                "invalid key (must be a non-empty string); "
                                "zero Redis calls made, legacy record untouched")

    legacy_key = registry._legacy_key(key)
    scoped_key = registry._key(tenant_id, key)
    claim_key = registry._claim_key(key)
    try:
        res = await registry._call(registry._redis.eval(
            _MIGRATE_LEGACY_LUA, 3, legacy_key, scoped_key, claim_key,
            tenant_id, "1" if delete_legacy else "0",
        ))
    except Exception as exc:
        return MigrationResult(
            MigrationStatus.ERROR,
            f"idempotency backend unavailable: {exc!r}; fail-closed, no partial mutation possible "
            "(the migration is a single atomic operation)",
        )
    try:
        status = MigrationStatus(registry._text(res[0]))
    except (IndexError, ValueError):
        return MigrationResult(MigrationStatus.ERROR, "malformed migration response; fail-closed")
    detail = registry._text(res[1]) if len(res) > 1 else ""

    if status == MigrationStatus.MIGRATED:
        return MigrationResult(status, "legacy record migrated into the tenant scope")
    if status == MigrationStatus.ALREADY_MIGRATED:
        return MigrationResult(status, "already migrated (idempotent no-op)")
    if status == MigrationStatus.ABSENT:
        return MigrationResult(status, "no legacy record exists; nothing to migrate")
    if status == MigrationStatus.CONFLICT:
        return MigrationResult(status, detail or "migration refused: conflicting durable state")
    return MigrationResult(MigrationStatus.ERROR, detail or "migration claim inconsistency; fail-closed")


class IdempotencyConfigError(Exception):
    """Raised when the idempotency backend is misconfigured (fail-closed start)."""


def idempotency_registry_from_env(env: Optional[Mapping[str, str]] = None):
    """Select an idempotency registry from configuration.

    ``MCC_IDEMPOTENCY_BACKEND=memory`` (default) or ``redis`` (requires
    ``MCC_REDIS_URL``). Refuses to silently fall back to in-memory when Redis is
    requested but unconfigured.

    ``MCC_DEPLOYMENT_MODE=enforcement`` additionally refuses ``memory`` —
    explicit or default — with the same ``IdempotencyConfigError``, never a
    downgrade: an enforcement deployment must not come up with per-process,
    non-durable logical-operation state (see
    ``docs/DURABLE_OPERATION_SAFETY.md``; mirrors
    ``nonce.nonce_registry_from_env``'s identical guard).
    """
    env = os.environ if env is None else env
    backend = env.get("MCC_IDEMPOTENCY_BACKEND", "memory").strip().lower()
    if backend in ("memory", "inmemory", "in-memory"):
        from .deployment_mode import is_enforcement_mode

        if is_enforcement_mode(env):
            raise IdempotencyConfigError(
                "MCC_DEPLOYMENT_MODE=enforcement refuses MCC_IDEMPOTENCY_BACKEND=memory "
                "(explicit or default); enforcement deployments require "
                "MCC_IDEMPOTENCY_BACKEND=redis with a usable MCC_REDIS_URL — no silent "
                "downgrade to volatile, non-durable logical-operation state"
            )
        return InMemoryIdempotencyRegistry()
    if backend == "redis":
        from . import redis_keys
        from .redis_client import RedisConfigError, redis_client_from_env

        try:
            client = redis_client_from_env(env)
        except RedisConfigError as exc:
            raise IdempotencyConfigError(
                "MCC_IDEMPOTENCY_BACKEND=redis requires MCC_REDIS_URL; refusing to "
                f"fall back to in-memory idempotency ({exc})"
            )
        return RedisIdempotencyRegistry(client, namespace=redis_keys.prefix("idem", env))
    raise IdempotencyConfigError(
        f"unknown MCC_IDEMPOTENCY_BACKEND={backend!r}; expected 'memory' or 'redis'"
    )
