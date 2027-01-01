"""Re-export: ``GovernedMCCClient`` lives in ``src/mcc_core/governed_client.py``.

Kept so the demos (``scenarios.py``, ``examples/pilot_reference_integration.py``)
and older imports keep working. Services import ``mcc_core.governed_client``.
"""
from mcc_core.governed_client import *  # noqa: F401,F403
from mcc_core.governed_client import (  # noqa: F401
    GovernedMCCClient,
    GovernedResult,
    OperatorConsole,
    default_demo_authority,
)
