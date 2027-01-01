"""CI guard: service code does not import from ``examples/``.

``examples/`` holds demos and reference scripts. It is not reviewed,
packaged or versioned as production code, so a running service must not
depend on it. Until 2027-01-01 the egress proxy and ``mcc_agent`` ran on
``GovernedMCCClient`` from ``examples/governed_agent/``, and every security
change to that production path landed in the examples directory. The class
now lives in ``src/mcc_core/governed_client.py``; this guard keeps it that
way.

Every ``.py`` file under the service roots below is parsed (never imported).
A file fails if it
  * imports ``examples`` or ``examples.<anything>`` (``import`` or
    ``from ... import``, at module level or inside a function), or
  * passes a string starting with ``examples`` to ``importlib.import_module``
    or ``__import__``.

A file that genuinely needs an example goes in ``EXEMPT`` with a reason. An
exemption that no longer matches a real import fails too, so the list
cannot go stale.
"""
from __future__ import annotations

import ast
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]

SERVICE_ROOTS = (
    "gateway",
    "egress_proxy",
    "src",
    "pilot",
    "pilot_api",
    "pilot_notify",
    "clinic_service",
    "server",
    "mcc",
    "sdk/python/src",
    "main.py",
)

EXEMPT = {
    "src/mcc_agent/demo.py":
        "runnable pilot demo (python -m mcc_agent.demo), not a service; uses the "
        "shared embedded-uvicorn lifecycle helper examples/_demo_server.py",
    "src/mcc_compliance/_stack.py":
        "certification harness: drives the reference governed agent example as "
        "the subject under test; never part of a running service",
    "src/mcc_compliance/adapters.py":
        "certification harness: the reference adapter certifies the reference "
        "governed agent example",
    "src/mcc_compliance/sdk_bridge.py":
        "certification harness: reuses the reference agent's ApprovalRequest "
        "shape for the ESCALATE vectors",
    "src/mcc_compliance/sdk_reference_adapter.py":
        "certification harness: reuses the reference agent's payload builder so "
        "identical proposals give identical verdicts",
}


def _is_examples(name: str | None) -> bool:
    return bool(name) and (name == "examples" or name.startswith("examples."))


def example_imports(source: str) -> list[int]:
    """Line numbers at which ``source`` imports from ``examples``."""
    lines = []
    for node in ast.walk(ast.parse(source)):
        if isinstance(node, ast.Import):
            if any(_is_examples(a.name) for a in node.names):
                lines.append(node.lineno)
        elif isinstance(node, ast.ImportFrom):
            if node.level == 0 and _is_examples(node.module):
                lines.append(node.lineno)
        elif isinstance(node, ast.Call) and node.args:
            func = node.func
            name = func.attr if isinstance(func, ast.Attribute) else getattr(func, "id", None)
            first = node.args[0]
            if (name in ("import_module", "__import__")
                    and isinstance(first, ast.Constant) and isinstance(first.value, str)
                    and _is_examples(first.value)):
                lines.append(node.lineno)
    return sorted(lines)


def _service_files():
    for root in SERVICE_ROOTS:
        path = ROOT / root
        files = [path] if path.is_file() else sorted(path.rglob("*.py"))
        for f in files:
            if "__pycache__" not in f.parts:
                yield f.relative_to(ROOT).as_posix()


def _scan() -> dict[str, list[int]]:
    found = {}
    for rel in _service_files():
        hits = example_imports((ROOT / rel).read_text(encoding="utf-8"))
        if hits:
            found[rel] = hits
    return found


def test_service_roots_exist():
    for root in SERVICE_ROOTS:
        assert (ROOT / root).exists(), f"{root} is listed as a service root but does not exist"
    assert sum(1 for _ in _service_files()) > 100


def test_no_service_module_imports_examples():
    offenders = {f: l for f, l in _scan().items() if f not in EXEMPT}
    assert not offenders, (
        "service code imports from examples/ (move the code into src/ or add an "
        f"EXEMPT entry with a reason): {offenders}")


def test_every_exemption_is_still_needed():
    found = _scan()
    stale = sorted(f for f in EXEMPT if f not in found)
    assert not stale, f"EXEMPT entries that no longer import examples/ (remove them): {stale}"


def test_every_exemption_has_a_reason():
    for f, reason in EXEMPT.items():
        assert len(reason.strip()) > 20, f


@pytest.mark.parametrize("source", [
    "import examples",
    "import examples.governed_agent.mcc_client as m",
    "from examples.governed_agent.mcc_client import GovernedMCCClient",
    "from examples import _demo_server",
    "def f():\n    from examples.governed_agent.agent import Agent\n",
    "import importlib\nimportlib.import_module('examples.governed_agent.mcc_client')",
    "from importlib import import_module\nimport_module('examples')",
    "__import__('examples.governed_agent')",
])
def test_detector_catches(source):
    assert example_imports(source)


@pytest.mark.parametrize("source", [
    "import examples_extra",
    "from mcc_core.governed_client import GovernedMCCClient",
    "from .examples import x",
    "s = 'examples/governed_agent/mcc_client.py'",
    "# from examples import x",
])
def test_detector_ignores(source):
    assert not example_imports(source)


def test_the_egress_proxy_and_mcc_agent_no_longer_use_examples():
    found = _scan()
    for f in ("egress_proxy/app.py", "egress_proxy/runtime.py", "src/mcc_agent/client.py"):
        assert f not in found
