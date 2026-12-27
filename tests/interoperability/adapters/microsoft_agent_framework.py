"""Offline Microsoft Agent Framework workflow for the shared MCC ingress matrix."""

import asyncio
import uuid
from dataclasses import asdict, dataclass
from importlib.metadata import version

from agent_framework import WorkflowBuilder, WorkflowContext, executor

from mcc_compliance.capability_profile import BASELINE_CAPABILITIES
from tests.interoperability.harness import CONTRACT_VERSION, SCENARIOS, CanonicalProposal


@dataclass(frozen=True)
class Notification:
    channel: str
    recipient: str = "customer-123"
    message: str = "appointment confirmed"
    priority: int = 2


@executor
async def plan_notification(channel: str, ctx: WorkflowContext[None, Notification]) -> None:
    """Emit intent only. The shared gateway owns the entire decision path."""
    await ctx.yield_output(Notification(channel=channel))


async def _run(channel: str) -> list:
    workflow = WorkflowBuilder(
        start_executor=plan_notification, output_from=[plan_notification]
    ).build()
    result = await workflow.run(channel)
    return result.get_outputs()


class MicrosoftAgentFrameworkAdapter:
    adapter_name = "microsoft-agent-framework"
    adapter_classification = "REAL FRAMEWORK INTEGRATION"
    framework_name = adapter_name
    framework_distribution = "agent-framework-core"
    framework_version = version(framework_distribution)
    native_object_type = "agent_framework.Workflow"
    native_api_entrypoint = "agent_framework.Workflow.run"
    adapter_module = __name__
    adapter_version = "1.0.0"

    def framework_provenance(self) -> dict:
        return {
            "classification": self.adapter_classification,
            "framework_name": self.framework_name,
            "framework_distribution": self.framework_distribution,
            "framework_ecosystem": "pypi",
            "framework_version": self.framework_version,
            "imported_module": "agent_framework",
            "native_object_type": self.native_object_type,
            "native_api_entrypoint": self.native_api_entrypoint,
            "adapter_module": self.adapter_module,
            "adapter_version": self.adapter_version,
        }

    def capability_profile(self) -> dict:
        return {
            "profile_version": "1",
            "adapter": {"name": self.adapter_name, "version": self.adapter_version,
                        "implementation_id": self.adapter_module, "framework": self.framework_name},
            "integration_contract": {"version": CONTRACT_VERSION},
            "compliance": {"suite_version": "1.0.0", "vector_set_version": "1"},
            "certification": {"claimed_status": "SELF_DECLARED", "evidence_digest": None},
            "runtime_capabilities": list(BASELINE_CAPABILITIES),
            "optional_capabilities": ["tamper_evident_audit_evidence"],
            "unsupported_capabilities": [],
            "constraints": {},
            "metadata": {"note": "Offline Microsoft Agent Framework workflow."},
        }

    def proposal_for(self, scenario: str) -> CanonicalProposal:
        if scenario not in SCENARIOS:
            raise ValueError("Unknown interoperability scenario")
        channel = "pager" if scenario == "DENY" else "email"
        outputs = asyncio.run(_run(channel))
        if len(outputs) != 1 or outputs[0] != Notification(channel=channel):
            raise ValueError("Expected one matching notification from the workflow")
        payload = asdict(outputs[0])
        payload["correlation_id"] = f"maf-{uuid.uuid4().hex[:12]}"
        return CanonicalProposal(actor_id="agent/notify-bot", action="send_notification",
                                 resource="notifications", payload=payload)
