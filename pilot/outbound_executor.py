"""OutboundHTTPExecutor — a real outbound HTTP call as the governed side effect.

This is the thing being *governed*, not a second gate. It performs an actual
HTTP request to an external upstream, but only when handed the verified Ed25519
decision token MCC issued for that exact operation. A direct or unauthorized
invocation is refused (``UnauthorizedExecution``) — there is no agent→executor
shortcut, and the executor performs no governance decision of its own.

It is reached only from inside ``EnforcementCoordinator.enforce`` (after the gate
verifies the token, consensus/challenge/approval predicates hold, idempotency and
velocity are reserved, and the pre-actuation audit record is written). It records
exactly what it sent so a caller can prove which body actually left the process —
the *authorized* body (the clamped one for CONSTRAIN), never the original.
"""

from __future__ import annotations

import copy
from dataclasses import dataclass
from typing import Any, Dict, List, Optional

import httpx

from mcc_core.execution_authorization import UnauthorizedExecution, VerifiesAuthorization

__all__ = ["OutboundCall", "OutboundHTTPExecutor", "UnauthorizedExecution"]


@dataclass
class OutboundCall:
    action: str
    url: str
    authorized_payload: Dict[str, Any]
    status_code: int
    audit_ref: Optional[str]
    correlation_id: Optional[str]
    transaction_id: Optional[str]


class OutboundHTTPExecutor(VerifiesAuthorization):
    """Performs a governed outbound HTTP POST to ``{base_url}/{action}``."""

    def __init__(self, base_url: str, *, timeout: float = 5.0,
                 identity_header: str = "X-MCC-Identity") -> None:
        self.base_url = base_url.rstrip("/")
        self.timeout = timeout
        self.identity_header = identity_header
        self._records: List[OutboundCall] = []

    @property
    def calls(self) -> List[OutboundCall]:
        return list(self._records)

    @property
    def executed(self) -> bool:
        return bool(self._records)

    def count(self) -> int:
        return len(self._records)

    def last(self) -> Optional[OutboundCall]:
        return self._records[-1] if self._records else None

    async def execute(
        self, action: str, authorized_payload: Dict[str, Any], *,
        authorization: Optional[Dict[str, Any]] = None,
        correlation_id: Optional[str] = None,
    ) -> Dict[str, Any]:
        """The ONLY entrypoint. Verifies the signed decision token for exactly this
        action and body, then performs the real outbound request with that body."""
        authorized_payload = copy.deepcopy(authorized_payload)
        await self._require_authorization(authorization, action=action, payload=authorized_payload)
        from mcc_core.action_name import action_endpoint_url
        from mcc_core.client_tls import httpx_client_context

        # R4: the action is one validated path segment. ActionNameError is
        # raised before any connection. A leading "/" used to be silently
        # stripped (sanitizing the signed action into a different string);
        # it is now rejected.
        url = action_endpoint_url(self.base_url, action)
        async with httpx.AsyncClient(timeout=self.timeout, verify=httpx_client_context()) as client:
            resp = await client.post(
                url, json=authorized_payload,
                headers={self.identity_header: str(authorization.get("subject", ""))})
        record = OutboundCall(
            action=action, url=url, authorized_payload=dict(authorized_payload),
            status_code=resp.status_code,
            audit_ref=authorization.get("audit_ref") if isinstance(authorization, dict) else None,
            correlation_id=correlation_id,
            transaction_id=authorization.get("transaction_id") if isinstance(authorization, dict) else None,
        )
        self._records.append(record)
        try:
            body = resp.json()
        except Exception:  # noqa: BLE001
            body = resp.text
        return {"executed": True, "action": action,
                "upstream_status": resp.status_code, "upstream_body": body}
