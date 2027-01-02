"""Nonce registries for replay protection.

Fail-closed by construction: if a registry cannot confirm a nonce is being
used for the first time — replay, outage, timeout, or any indeterminate
answer — the nonce is treated as unusable and execution is denied.

* ``RedisNonceRegistry``    — production, multi-instance. Atomic ``SET NX EX``;
                              a single shared Redis makes replay protection
                              hold across every gate instance.
* ``InMemoryNonceRegistry`` — local development and single-instance pilots.
                              Rejects replays within one process only; not
                              shared across instances, not durable.
* ``NonceRegistry``         — backward-compatible alias of
                              ``RedisNonceRegistry`` (kept for existing call
                              sites that inject a Redis-like client).

``nonce_registry_from_env`` selects the backend from configuration and
*refuses to silently fall back* from Redis to in-memory: in an enforcement
deployment a misconfigured or missing Redis is an error, not a downgrade.

``MCC_DEPLOYMENT_MODE=enforcement`` (see ``mcc_core.deployment_mode``)
additionally refuses to select ``InMemoryNonceRegistry`` at all — explicitly
or by default — because volatile, non-shared replay state does not survive
a restart and does not protect a multi-instance deployment. This is a
selection-time guard only; it does not change either registry's own
``consume`` semantics.
"""

from __future__ import annotations

import asyncio
import os
from typing import Any, Dict, Mapping, Optional

# Defensive bounds applied to every derived nonce TTL. The TTL is computed
# upstream from the decision token's validity window (see ExecutionGate); these
# bounds stop a malformed or hostile window from requesting a 0/negative or
# unbounded expiry on the Redis key.
DEFAULT_OP_TIMEOUT_SECONDS = 0.5
DEFAULT_MIN_TTL_SECONDS = 1
DEFAULT_MAX_TTL_SECONDS = 900


class NonceConfigError(Exception):
    """Raised when the nonce backend is misconfigured (fail-closed at startup)."""


class RedisNonceRegistry:
    """Production replay protection backed by Redis ``SET NX EX``.

    The claim is atomic: ``SET key 1 NX EX ttl`` either creates the key (first
    use → True) or does nothing because it already exists (replay → None). A
    single Redis shared by every gate instance therefore rejects cross-instance
    replays — the property in-memory protection cannot provide.

    Fail-closed: an unreachable Redis, a slow Redis (operation timeout), or any
    return value that is not an unambiguous success is treated as "cannot
    confirm first use" and denies. The registry never raises out of
    ``consume`` — it returns ``False``.
    """

    def __init__(
        self,
        redis_client: Any,
        *,
        namespace: str = "mcc:nonce:",
        op_timeout_seconds: float = DEFAULT_OP_TIMEOUT_SECONDS,
        min_ttl_seconds: int = DEFAULT_MIN_TTL_SECONDS,
        max_ttl_seconds: int = DEFAULT_MAX_TTL_SECONDS,
    ) -> None:
        self._redis = redis_client
        self._namespace = namespace
        self._op_timeout_seconds = op_timeout_seconds
        self._min_ttl_seconds = min_ttl_seconds
        self._max_ttl_seconds = max_ttl_seconds

    @classmethod
    def from_url(
        cls,
        url: str,
        *,
        namespace: str = "mcc:nonce:",
        op_timeout_seconds: float = DEFAULT_OP_TIMEOUT_SECONDS,
        connect_timeout_seconds: float = 1.0,
        min_ttl_seconds: int = DEFAULT_MIN_TTL_SECONDS,
        max_ttl_seconds: int = DEFAULT_MAX_TTL_SECONDS,
    ) -> "RedisNonceRegistry":
        """Build a registry from a ``redis://`` URL.

        Connection is lazy (no I/O here), so construction succeeds even before
        Redis is reachable; the first ``consume`` is where an outage surfaces
        — and it surfaces as a denial, not a fallback.
        """
        import redis.asyncio as redis  # local import: optional in dev

        client = redis.from_url(
            url,
            socket_timeout=op_timeout_seconds,
            socket_connect_timeout=connect_timeout_seconds,
            decode_responses=True,
        )
        return cls(
            client,
            namespace=namespace,
            op_timeout_seconds=op_timeout_seconds,
            min_ttl_seconds=min_ttl_seconds,
            max_ttl_seconds=max_ttl_seconds,
        )

    def _bounded_ttl(self, ttl_seconds: int) -> Optional[int]:
        """The record's TTL, or None when the caller needs a longer one than
        this registry keeps. Shortening it instead would free the nonce while
        its token is still valid."""
        try:
            ttl = int(ttl_seconds)
        except (TypeError, ValueError):
            return None
        return None if ttl > self._max_ttl_seconds else max(self._min_ttl_seconds, ttl)

    async def consume(self, nonce: str, ttl_seconds: int = 300) -> bool:
        try:
            return await self.consume_or_raise(nonce, ttl_seconds)
        except NonceStoreUnavailable:
            return False

    async def consume_or_raise(self, nonce: str, ttl_seconds: int = 300) -> bool:
        """Like ``consume``, but a store that cannot answer raises
        :class:`NonceStoreUnavailable` instead of looking like a replay, so a
        caller can report an outage as an outage. Still never True unless the
        nonce was claimed now."""
        if not nonce or not isinstance(nonce, str):
            return False
        ttl = self._bounded_ttl(ttl_seconds)
        if ttl is None:
            return False
        try:
            stored = await asyncio.wait_for(
                self._redis.set(self._namespace + nonce, "1", nx=True, ex=ttl),
                timeout=self._op_timeout_seconds,
            )
        except Exception as exc:
            # Unreachable, timed out, connection reset, etc. -> fail closed.
            raise NonceStoreUnavailable(type(exc).__name__) from exc
        if stored is True:
            return True  # first use: the key was created
        if stored is None:
            return False  # replay: key already existed (NX no-op)
        # Anything else is an answer we cannot interpret as a definite first
        # use. Fail closed rather than guess.
        raise NonceStoreUnavailable(f"uninterpretable reply {type(stored).__name__}")


# Backward-compatible name. Existing call sites inject a Redis-like client
# positionally — that contract is unchanged.
NonceRegistry = RedisNonceRegistry


class NonceStoreUnavailable(Exception):
    """The nonce store could not give a definite answer (not a replay)."""


class InMemoryNonceRegistry:
    """Single-process replay protection (dev / single-instance pilots).

    Same async ``consume`` contract as ``RedisNonceRegistry``. Fail-closed on a
    non-string/empty nonce and on replay. Expired entries are purged lazily.
    Not shared across processes and not durable — use ``RedisNonceRegistry``
    for any multi-instance or enforcement deployment.
    """

    def __init__(self) -> None:
        self._seen: Dict[str, float] = {}
        # (expiry, nonce) min-heap: expired entries are dropped in O(log n)
        # each. The earlier full scan on every call made each consume O(n),
        # so throughput fell steadily under sustained load (about 10k ops/s
        # with 10k live nonces, about 500 ops/s with 100k).
        self._expiry: list = []

    async def consume(self, nonce: str, ttl_seconds: int = 300) -> bool:
        if not nonce or not isinstance(nonce, str):
            return False
        import heapq
        import time

        now = time.monotonic()
        while self._expiry and self._expiry[0][0] <= now:
            exp, stale = heapq.heappop(self._expiry)
            if self._seen.get(stale) == exp:
                del self._seen[stale]
        exp = self._seen.get(nonce)
        if exp is not None and exp > now:
            return False
        exp = now + ttl_seconds
        self._seen[nonce] = exp
        heapq.heappush(self._expiry, (exp, nonce))
        return True

    async def consume_or_raise(self, nonce: str, ttl_seconds: int = 300) -> bool:
        return await self.consume(nonce, ttl_seconds)


def nonce_registry_from_env(env: Optional[Mapping[str, str]] = None):
    """Select a nonce registry from configuration.

    * ``MCC_NONCE_BACKEND=memory`` (default) -> ``InMemoryNonceRegistry``.
    * ``MCC_NONCE_BACKEND=redis``            -> ``RedisNonceRegistry`` built
      from ``MCC_REDIS_URL``.

    Refuses to silently fall back: selecting ``redis`` without a usable
    ``MCC_REDIS_URL`` raises ``NonceConfigError`` instead of quietly returning
    an in-memory registry. An enforcement deployment that asked for Redis must
    fail to start rather than run with unshared, non-durable replay state.

    ``MCC_DEPLOYMENT_MODE=enforcement`` additionally refuses ``memory`` —
    explicit or default — with the same ``NonceConfigError``, never a
    downgrade: a production/enforcement deployment must not come up with
    volatile, per-process replay state.
    """
    env = os.environ if env is None else env
    backend = env.get("MCC_NONCE_BACKEND", "memory").strip().lower()

    if backend in ("memory", "inmemory", "in-memory"):
        from .deployment_mode import is_enforcement_mode

        if is_enforcement_mode(env):
            raise NonceConfigError(
                "MCC_DEPLOYMENT_MODE=enforcement refuses MCC_NONCE_BACKEND=memory "
                "(explicit or default); enforcement deployments require "
                "MCC_NONCE_BACKEND=redis with a usable MCC_REDIS_URL — no silent "
                "downgrade to volatile, non-durable replay state"
            )
        return InMemoryNonceRegistry()

    if backend == "redis":
        from . import redis_keys
        from .redis_client import RedisConfigError, redis_client_from_env

        try:
            client = redis_client_from_env(env)
        except RedisConfigError as exc:
            raise NonceConfigError(
                "MCC_NONCE_BACKEND=redis requires MCC_REDIS_URL; refusing to "
                f"fall back to in-memory replay protection ({exc})"
            )
        return RedisNonceRegistry(client, namespace=redis_keys.prefix("nonce", env))

    raise NonceConfigError(
        f"unknown MCC_NONCE_BACKEND={backend!r}; expected 'memory' or 'redis'"
    )
