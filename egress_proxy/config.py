"""Egress proxy configuration (trusted deployment config; never caller input).

Destination restrictions and the egress authority come from here / MCC policy —
never an implicit permissive default. Secrets are file paths or references, never
inline values.
"""

from __future__ import annotations

from typing import List, Optional

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


def _csv(value: str) -> List[str]:
    return [v.strip().lower() for v in value.split(",") if v.strip()]


def _names(value: str) -> List[str]:
    return [v.strip() for v in value.split(",") if v.strip()]


class EgressSettings(BaseSettings):
    # Deployment posture.
    mcc_env: str = "dev"                      # "pilot" tightens fail-closed startup
    api_key: str = "egress-demo-key"          # caller X-API-Key
    operator_api_key: str = ""                # X-Operator-Key; empty disables approvals
    # F1b: the tenant this runtime serves; X-API-Key must be a registered
    # per-agent credential of THIS tenant (MCC_AGENT_CREDENTIALS_CONFIG).
    tenant_id: str = "governed-agent-demo"

    # Egress authority (the MCC policy the embedded runtime evaluates).
    egress_actor_mandate: str = "agent/egress"   # who holds the http.egress mandate
    allowed_hosts: str = ""                   # CSV; empty = none (deny-by-default)
    allowed_methods: str = "get,post,put,patch,delete"
    # CSV of query parameter NAMES a request may carry (exact, case-sensitive).
    # Empty = none: a request with any query parameter is denied. Listing a
    # name allows any value for it; ``max_amount`` reads the JSON body only.
    allowed_query_params: str = ""
    # CSV of URL paths / top-level JSON body field names a request may carry.
    # Not set (None): unrestricted, and refused in enforcement mode. Set but
    # empty: none. See egress_proxy.runtime.EgressAuthorityModel.
    allowed_paths: Optional[str] = None       # "/charge,/campaigns/*/budget"
    allowed_body_fields: Optional[str] = None
    max_amount: Optional[int] = None          # CONSTRAIN cap on body.amount (if any)

    # At most this many refused requests per principal in any trailing window;
    # after that the proxy answers 429 without evaluating. 0 = no limit, and
    # refused in enforcement mode. See egress_proxy.refusal_limit.
    max_refusals: int = Field(default=30, ge=0)
    refusal_window_seconds: int = Field(default=60, ge=10)

    # Destination safety (SSRF). Loopback/private allowed ONLY by explicit config
    # (test/dev); production keeps them off and relies on network policy.
    allow_loopback: bool = False
    allow_private: bool = False
    allow_link_local: bool = False

    # TLS / scheme posture. Production is HTTPS-only with strict TLS verification.
    require_https: bool = True
    allow_http: bool = False                  # test/dev override; never in production
    tls_ca_file: str = ""                     # trust exactly this CA (tests); else system roots
    tls_min_version: str = "1.2"              # "1.2" or "1.3"
    # Redirects disabled by default (the governed action is one request). A
    # positive cap follows redirects with per-hop re-validation + header stripping.
    max_redirects: int = 0

    # Credential references. The provider resolves secrets ONLY inside the executor
    # after authorization. "none" disables credentials; "env"/"memory" load a
    # secret-free config mapping refs->scope/type, with raw values from env vars.
    # External secret managers (Vault/AWS/GCP/Azure/k8s) are future adapters.
    credential_provider: str = "none"         # none | env | memory
    credential_config: str = ""               # path to a secret-free JSON config

    # Mandatory Multi-Context Consensus (reuses the runtime's verifier/challenge).
    require_consensus: bool = False
    consensus_threshold: int = 3
    consensus_trust_config: str = ""          # path to evaluator public-key trust set

    # Signing (decision-token key). Empty -> ephemeral dev key (reported in /ready).
    signing_key_path: str = ""
    signing_key_id: str = "mcc-egress-signer"
    policy_id: str = "mcc.egress/v1"
    audience: str = "mcc-egress-gate"
    audit_log_path: str = "egress-audit.jsonl"

    # Transport limits.
    connect_timeout_seconds: float = 2.0
    read_timeout_seconds: float = 5.0
    total_timeout_seconds: float = 8.0
    max_response_bytes: int = 1048576

    model_config = SettingsConfigDict(env_prefix="MCC_EGRESS_")

    def allowed_hosts_list(self) -> List[str]:
        return _csv(self.allowed_hosts)

    def allowed_methods_list(self) -> List[str]:
        return [m.upper() for m in _csv(self.allowed_methods)]

    # Parameter names, paths and field names are case-sensitive: not _csv().

    def allowed_query_params_list(self) -> List[str]:
        return _names(self.allowed_query_params)

    def allowed_paths_list(self) -> Optional[List[str]]:
        return None if self.allowed_paths is None else _names(self.allowed_paths)

    def allowed_body_fields_list(self) -> Optional[List[str]]:
        return None if self.allowed_body_fields is None else _names(self.allowed_body_fields)
