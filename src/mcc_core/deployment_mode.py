"""Deployment-mode selection — the one explicit switch between
reference/development posture and production/enforcement posture for
subsystems whose *default* configuration is safe for development but must
never be silently reused in a real deployment.

This is deliberately narrow and does not replace or widen ``MCC_ENV``
(``gateway.trust.trust_set_from_env``). ``MCC_ENV=pilot`` gates exactly the
external-mandate trust-config requirement and Redis key-namespacing — see
``docs/PILOT_VOLTAGENT_DEPLOYMENT.md``'s own explicit statement that its
Redis-backed durability is "enforced by ``MCC_*_BACKEND=redis``, independent
of ``MCC_ENV``." Overloading ``MCC_ENV=pilot`` to also gate nonce-backend
durability or Attester assessment-provider trust would silently widen what
``MCC_ENV`` means and contradict that documented boundary. This module is
the additional, minimal switch those subsystems need instead:

    MCC_DEPLOYMENT_MODE=reference     (default) — development, local
                                       reference runs, single-instance
                                       pilots. Volatile backends and
                                       reference/test providers remain
                                       intentionally usable.
    MCC_DEPLOYMENT_MODE=enforcement   — production / enforcement
                                       deployment. Every subsystem that
                                       owns a durability- or trust-sensitive
                                       default consults ``is_enforcement_mode``
                                       and fails closed rather than silently
                                       accepting a development-grade default.

No decision, execution, or replay logic lives here — this module only
answers "which posture is configured," fail-closed on an unrecognized
value. It is deliberately excluded from the curated ``mcc-core`` wheel
(``setup.py``'s allow-list), the same as ``nonce``/``authority``/etc.
"""

from __future__ import annotations

import os
from typing import Iterable, List, Mapping, Optional

_VALID_MODES = ("reference", "enforcement")


class DeploymentModeConfigError(Exception):
    """Raised when ``MCC_DEPLOYMENT_MODE`` is set to an unrecognized value."""


class EnforcementConfigError(RuntimeError):
    """An enforcement deployment was started with development-grade settings.

    ``problems`` lists every one found. Messages name the setting and never
    contain a key value."""

    def __init__(self, problems: Iterable[str]) -> None:
        self.problems: List[str] = list(problems)
        super().__init__(
            "MCC_DEPLOYMENT_MODE=enforcement refuses to start with development "
            "settings: " + "; ".join(self.problems))


# API keys published in this repository (code defaults, compose files, example
# env files). Anyone can read them, so none of them authenticates anybody.
PUBLISHED_API_KEYS = frozenset({
    "demo-key", "agent-key", "op-key", "egress-demo-key",
    "pilot-agent-key", "pilot-operator-key",
})
_PLACEHOLDER_PREFIXES = ("change-me", "changeme")
MIN_API_KEY_LENGTH = 16


def api_key_problem(name: str, value: Optional[str]) -> Optional[str]:
    """Why ``value`` is unusable as an enforcement API key, or ``None``."""
    key = (value or "").strip()
    if not key:
        return f"{name} is empty"
    lowered = key.lower()
    if lowered in PUBLISHED_API_KEYS or lowered.startswith(_PLACEHOLDER_PREFIXES):
        return f"{name} is a published demo or placeholder key"
    if len(key) < MIN_API_KEY_LENGTH:
        return f"{name} is shorter than {MIN_API_KEY_LENGTH} characters"
    return None


def service_key_problems(*, api_key_name: str, api_key: Optional[str],
                         operator_key_name: Optional[str] = None,
                         operator_key: Optional[str] = None) -> List[str]:
    """Problems with a service's agent key and, if one is set, its operator
    key. An empty operator key is fine: it disables operator actions."""
    problems = [api_key_problem(api_key_name, api_key)]
    if operator_key_name and operator_key:
        problems.append(api_key_problem(operator_key_name, operator_key))
        if api_key and operator_key.strip() == api_key.strip():
            problems.append(
                f"{operator_key_name} equals {api_key_name}: the agent could "
                "approve its own requests")
    return [p for p in problems if p]


def refuse_development_settings(problems: Iterable[Optional[str]]) -> None:
    """Raise :class:`EnforcementConfigError` listing every non-empty problem.
    Callers check ``is_enforcement_mode`` first."""
    found = [p for p in problems if p]
    if found:
        raise EnforcementConfigError(found)


def refuse_legacy_isolation(setting: str, mode: str,
                            env: Optional[Mapping[str, str]] = None) -> None:
    """Refuse a legacy isolation mode in an enforcement deployment.

    The legacy modes exist for migration and switch off tenant isolation or
    per-agent identity. Called wherever such a mode is selected, so every
    service that honours the setting refuses it, not only the ones with an
    ``enforcement_problems`` list."""
    if is_enforcement_mode(env):
        raise EnforcementConfigError(
            [f"{setting}={mode} disables an isolation guarantee (migration only)"])


def deployment_mode_from_env(env: Optional[Mapping[str, str]] = None) -> str:
    """Return ``"reference"`` (default) or ``"enforcement"``.

    Fails closed on an unrecognized value rather than silently treating it
    as either posture.
    """
    env = os.environ if env is None else env
    mode = env.get("MCC_DEPLOYMENT_MODE", "reference").strip().lower()
    if mode not in _VALID_MODES:
        raise DeploymentModeConfigError(
            f"unknown MCC_DEPLOYMENT_MODE={mode!r}; expected 'reference' or 'enforcement'"
        )
    return mode


def is_enforcement_mode(env: Optional[Mapping[str, str]] = None) -> bool:
    """``True`` iff ``MCC_DEPLOYMENT_MODE=enforcement``."""
    return deployment_mode_from_env(env) == "enforcement"


__all__ = [
    "DeploymentModeConfigError",
    "EnforcementConfigError",
    "api_key_problem",
    "deployment_mode_from_env",
    "is_enforcement_mode",
    "refuse_development_settings",
    "refuse_legacy_isolation",
    "service_key_problems",
]
