"""Interoperability suite fixtures (PR #48).

One shared out-of-process Gateway per test session (boot is expensive; every
adapter proof reuses the same real instance). The ADAPTERS registry is the single
place future framework adapters (48b–e) are added.
"""

from __future__ import annotations

import sys
from importlib.metadata import PackageNotFoundError, version
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
for p in (ROOT / "src", ROOT / "sdk" / "python" / "src", ROOT):
    if str(p) not in sys.path:
        sys.path.insert(0, str(p))

from tests.interoperability.adapters.generic_http import GenericHttpAdapter  # noqa: E402
from tests.interoperability.harness import SharedGovernedGateway  # noqa: E402

# The adapter matrix. 48a ships the framework-neutral HTTP integration; the real
# framework adapters (VoltAgent / LangGraph / CrewAI / AutoGen) are added in 48b–e.
# A framework adapter is registered only when its optional framework distribution is
# installed, so the base interoperability job (no heavy framework deps) still runs the
# framework-neutral proof; a dedicated CI job installs the framework and asserts it is
# exercised (a required adapter is never silently skipped there).
ADAPTERS = [GenericHttpAdapter()]

try:  # 48b — real LangGraph (optional dependency: langgraph)
    from tests.interoperability.adapters.langgraph_adapter import LangGraphAdapter
    ADAPTERS.append(LangGraphAdapter())
except ImportError:
    pass

try:  # 48c — real AutoGen (optional dependencies: autogen-agentchat + autogen-core)
    from tests.interoperability.adapters.autogen_adapter import AutoGenAdapter
    ADAPTERS.append(AutoGenAdapter())
except ImportError:
    pass

try:  # 48d — real CrewAI (optional dependency: crewai)
    from tests.interoperability.adapters.crewai_adapter import CrewAIAdapter
    ADAPTERS.append(CrewAIAdapter())
except ImportError:
    pass

try:  # 48e — real VoltAgent (Node/TS; requires node + integrations/voltagent deps)
    from tests.interoperability.adapters.voltagent_adapter import VoltAgentAdapter
    ADAPTERS.append(VoltAgentAdapter())
except ImportError:
    pass


# Only an absent optional distribution is optional. Broken imports must surface.
try:
    version("agent-framework-core")
except PackageNotFoundError:
    pass
else:
    from tests.interoperability.adapters.microsoft_agent_framework import MicrosoftAgentFrameworkAdapter
    ADAPTERS.append(MicrosoftAgentFrameworkAdapter())


# Package scope (not session): the shared Gateway subprocess + the in-process mock
# upstream server are torn down as soon as the interoperability package finishes, so
# their background threads never pollute other test modules' thread-leak guards.
@pytest.fixture(scope="package")
def shared_gateway():
    gw = SharedGovernedGateway()
    try:
        yield gw
    finally:
        gw.close()
