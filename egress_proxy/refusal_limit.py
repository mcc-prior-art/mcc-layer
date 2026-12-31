"""Limit how many refusals one principal can collect in a time window.

Every refusal tells the caller something about the policy. Without a limit an
agent can search for its edges (hosts, paths, field names, amount bounds) as
fast as it can send requests, and each attempt also costs one durable audit
write. This limiter only ever refuses more: it never turns a refusal into an
authorization.

It reuses the runtime's velocity registry. A request reserves a slot *before*
it is evaluated and gives it back unless it ends in a refusal, so concurrent
requests cannot collect more refusals than the limit. The cost of that: slots
held by requests in flight count too, so the limit also bounds how many
requests one principal can have in flight.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Optional

from mcc_core import VelocityLimit
from mcc_core.profiles import VelocityDescriptor


class RefusalLimited(Exception):
    """The principal has used up its refusals. ``first`` is true once per
    window: only that request is written to the audit chain."""

    def __init__(self, *, first: bool) -> None:
        super().__init__("refusal limit exceeded")
        self.first = first


class RefusalLimiterUnavailable(Exception):
    """The registry could not answer; the caller must fail closed."""


@dataclass(frozen=True)
class RefusalSlot:
    descriptor: VelocityDescriptor
    now: Optional[float]


class RefusalLimiter:
    def __init__(self, registry: Any, *, tenant_id: str, max_refusals: int,
                 window_seconds: int) -> None:
        self._registry = registry
        self._tenant_id = tenant_id
        dimensions = ("tenant", "actor")
        self._limit = VelocityLimit(
            name="egress-refusals", window_seconds=window_seconds,
            max_count=max_refusals, aggregate_by=dimensions)
        self._notice = VelocityLimit(
            name="egress-refusals-notice", window_seconds=window_seconds,
            max_count=1, aggregate_by=dimensions)

    async def acquire(self, actor: str) -> RefusalSlot:
        descriptor = VelocityDescriptor(
            dimensions={"tenant": self._tenant_id, "actor": actor})
        got = await self._registry.reserve(self._limit, descriptor)
        if got.reserved:
            return RefusalSlot(descriptor, got.now)
        if not got.breaches:        # no breach reported: the registry failed
            raise RefusalLimiterUnavailable(got.reason)
        notice = await self._registry.reserve(self._notice, descriptor)
        raise RefusalLimited(first=notice.reserved)

    async def release(self, slot: RefusalSlot) -> None:
        """Give the slot back. If this fails the slot expires with the window."""
        await self._registry.release(self._limit, slot.descriptor, now=slot.now)
