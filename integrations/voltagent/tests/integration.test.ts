import { describe, expect, it } from "vitest";
import { agentEnv, buildGovernedAgentFromEnv, createGovernedAgent } from "../src/agent.js";
import { MccClient } from "../src/mcc-client.js";
import { createDeterministicModel } from "../src/model.js";
import { type ProposalIdentity, buildProposal } from "../src/schemas.js";
import { createGovernedNotificationTool } from "../src/tools/governed-notification.js";
import {
  API_KEY,
  EVALUATOR_PORTS,
  GATEWAY_URL,
  OPERATOR_KEY,
  QUORUM_URL,
  SKIP_INTEGRATION,
  agentKey,
  signingAgentEnv,
} from "./_config.js";

const IDENTITY: ProposalIdentity = { actor: "agent/notify-bot", resource: "crm" };

// V05 (part 2) + F1: an agent acting as `actor` presents its OWN credential on
// every governed route -- /evaluate, /consensus/*, the quorum's /vote and the
// identity routes. The shared tenant key grants no agent identity.
function agentClient(actor: string = IDENTITY.actor): MccClient {
  return new MccClient({ gatewayUrl: GATEWAY_URL, quorumUrl: QUORUM_URL, apiKey: agentKey(actor) });
}
function operatorClient(actor?: string): MccClient {
  return new MccClient({
    gatewayUrl: GATEWAY_URL,
    quorumUrl: QUORUM_URL,
    apiKey: actor ? agentKey(actor) : API_KEY,
    operatorKey: OPERATOR_KEY,
  });
}
function propose(
  over: Partial<{
    recipient: string;
    message: string;
    priority: "low" | "normal" | "high" | "urgent";
    channel: "email" | "sms" | "pager";
    correlationId: string;
  }>,
  identity = IDENTITY,
) {
  return buildProposal(
    {
      recipient: over.recipient ?? "customer-123",
      message: over.message ?? "your order is approved",
      priority: over.priority ?? "normal",
      channel: over.channel ?? "email",
      correlationId: over.correlationId,
    },
    identity,
  );
}

describe.skipIf(SKIP_INTEGRATION)("VoltAgent governed integration (real MCC gateway)", () => {
  it("A. ALLOW -> genuine EXECUTED with a verified external receipt + valid audit", async () => {
    const out = await agentClient().governNotification(
      propose({ correlationId: "corr-it-allow" }),
      "corr-it-allow",
    );
    expect(out.verdict).toBe("ALLOW");
    expect(out.status).toBe("EXECUTED");
    expect(out.executed).toBe(true);
    expect(out.receipt?.receiptVerified).toBe(true);
    expect(out.receipt?.correlationId).toBe("corr-it-allow");
    expect((await agentClient().verifyAudit("corr-it-audit")).valid).toBe(true);
  });

  it("B. DENY -> not executed, external service never called", async () => {
    const out = await agentClient().governNotification(
      propose({ channel: "pager" }),
      "corr-it-deny",
    );
    expect(out.verdict).toBe("DENY");
    expect(out.executed).toBe(false);
    expect(out.status).toBe("BLOCKED");
    expect(out.receipt).toBeUndefined();
  });

  it("D. CONSTRAIN -> only the clamped payload is executed and bound to the receipt", async () => {
    const out = await agentClient().governNotification(
      propose({ priority: "urgent" }),
      "corr-it-con",
    );
    expect(out.verdict).toBe("CONSTRAIN");
    expect(out.executed).toBe(true);
    expect(out.appliedConstraints.length).toBeGreaterThan(0);
    expect(out.finalPayload?.priority).toBe(3); // clamped, not the original 9
    expect(out.receipt?.received).toBe(true);
  });

  it("C. ESCALATE -> PENDING_APPROVAL before approval; EXECUTED only after a valid operator approval", async () => {
    const proposal = propose(
      { correlationId: "corr-it-esc" },
      { actor: "agent/unknown", resource: "crm" },
    );
    const pending = await agentClient("agent/unknown").governNotification(proposal, "corr-it-esc");
    expect(pending.verdict).toBe("ESCALATE");
    expect(pending.executed).toBe(false);
    expect(pending.status).toBe("PENDING_APPROVAL");
    expect(pending.approvalRequestId).toBeTruthy();

    // Operator (separate authority, holds the operator key) approves; the
    // approved execution is presented with agent/unknown's own credential
    // (V05 part 2: the shared tenant key cannot execute as an agent).
    const op = operatorClient("agent/unknown");
    const granted = await op.approveAsOperator(pending.approvalRequestId as string, "corr-it-esc");
    const done = await op.executeApprovedNotification(
      proposal,
      pending.approvalRequestId as string,
      granted.mandate,
      "corr-it-esc",
    );
    expect(done.status).toBe("EXECUTED");
    expect(done.receipt?.receiptVerified).toBe(true);
  });

  it("F1. another agent's credential cannot obtain consensus or execute as notify-bot", async () => {
    // agent/unknown presents its OWN credential but proposes as agent/notify-bot:
    // the gateway (/evaluate, /consensus/*) and the quorum (/vote) refuse.
    const proposal = propose({ correlationId: "corr-it-f1" });
    const refused = await agentClient("agent/unknown").governNotification(proposal, "corr-it-f1");
    expect(refused.executed).toBe(false);
    expect(refused.status).toBe("ERROR");
    expect(refused.error).toMatch(/AGENT_PRINCIPAL_MISMATCH/);
    expect(refused.receipt).toBeUndefined();
    // Positive control: notify-bot executes the very same proposal.
    const ok = await agentClient().governNotification(proposal, "corr-it-f1");
    expect(ok.status).toBe("EXECUTED");
    expect(ok.receipt?.receiptVerified).toBe(true);
  });

  it("F. duplicate execution (same idempotency key) does not run twice", async () => {
    const p = propose({ correlationId: "corr-it-dupe" });
    const first = await agentClient().governNotification(p, "corr-it-dupe", {
      idempotencyKey: "idem-1",
    });
    expect(first.executed).toBe(true);
    const second = await agentClient().governNotification(p, "corr-it-dupe", {
      idempotencyKey: "idem-1",
    });
    expect(second.executed).toBe(false); // deduped by MCC-Core, not re-executed
  });

  it("propagates the correlation id through to the governed outcome", async () => {
    const out = await agentClient().governNotification(
      propose({ correlationId: "corr-trace-9" }),
      "corr-trace-9",
    );
    expect(out.correlationId).toBe("corr-trace-9");
  });

  it("the governed tool maps args -> contract -> governed execution", async () => {
    const tool = createGovernedNotificationTool({ client: agentClient(), identity: IDENTITY });
    // Call the tool's execute directly (as VoltAgent would after tool selection).
    const out = (await (
      tool.execute as (a: unknown, o?: unknown) => Promise<{ status: string; executed: boolean }>
    )({ recipient: "customer-55", message: "hi", priority: "normal", channel: "email" }, {})) as {
      status: string;
      executed: boolean;
    };
    expect(out.status).toBe("EXECUTED");
    expect(out.executed).toBe(true);
  });

  it("the real VoltAgent agent selects the governed tool and gets a governed result", async () => {
    let captured: { status: string; executed: boolean } | undefined;
    const agent = createGovernedAgent({
      client: agentClient(),
      identity: IDENTITY,
      model: createDeterministicModel(),
      onOutcome: (o) => {
        captured = o as unknown as { status: string; executed: boolean };
      },
    });
    await agent.generateText("Send a confirmation to customer-123 that their order was approved");
    expect(captured?.status).toBe("EXECUTED");
    expect(captured?.executed).toBe(true);
  });
});

// The agents as the Docker pilots run them: an Ed25519 key from the
// provisioner, every request signed, no bearer key anywhere.
interface Sent {
  url: string;
  init: RequestInit;
}

function signingClient(
  principal: string,
  sent: Sent[] = [],
  operatorKey?: string,
  reachable: (url: string) => boolean = () => true,
): MccClient {
  const { gatewayUrl, quorumUrl, signing } = agentEnv(signingAgentEnv(principal));
  const fetchImpl: typeof fetch = (url, init) => {
    if (!reachable(String(url))) return Promise.reject(new Error("unreachable"));
    sent.push({ url: String(url), init: init ?? {} });
    return fetch(url, init);
  };
  return new MccClient({ gatewayUrl, quorumUrl, signing, operatorKey, fetchImpl });
}

async function resend(sent: Sent, headers = sent.init.headers) {
  const { method, body } = sent.init;
  const resp = await fetch(sent.url, { method, body, headers });
  return { status: resp.status, detail: ((await resp.json()) as { detail?: string }).detail };
}

describe.skipIf(SKIP_INTEGRATION)("an agent that signs its requests (real MCC gateway)", () => {
  it("ALLOW and CONSTRAIN execute through the quorum; nothing sent works a second time", async () => {
    const sent: Sent[] = [];
    const client = signingClient("agent/notify-bot", sent);
    const allow = await client.governNotification(
      propose({ correlationId: "corr-sig-1", message: "готово ✓ 😀" }),
      "corr-sig-1",
    );
    expect(allow.error).toBeUndefined();
    expect(allow.status).toBe("EXECUTED");
    expect(allow.receipt?.receiptVerified).toBe(true);
    const clamped = await client.governNotification(
      propose({ correlationId: "corr-sig-2", priority: "urgent" }),
      "corr-sig-2",
    );
    expect(clamped.verdict).toBe("CONSTRAIN");
    expect(clamped.status).toBe("EXECUTED");
    expect(clamped.finalPayload?.priority).toBe(3);

    const votes = sent.filter((s) => s.url.endsWith("/vote"));
    expect(new Set(votes.map((s) => s.url)).size).toBe(3);
    expect(votes.length).toBe(6);
    // A vote request to one evaluator is nothing to another.
    const other = { url: String(votes[1]?.url), init: votes[0]?.init ?? {} };
    expect((await resend(other)).detail).toBe("AGENT_SIGNATURE_WRONG_AUDIENCE");
    for (const request of sent) {
      expect(new Headers(request.init.headers).has("x-api-key")).toBe(false);
      expect(await resend(request)).toEqual({ status: 401, detail: "AGENT_SIGNATURE_REPLAYED" });
    }
    // Nor does the question the quorum passed on to the gateway.
    const vote = sent.find((s) => s.url.endsWith("/vote"));
    const { evaluate_request } = JSON.parse(String(vote?.init.body));
    const evaluate = {
      url: `${GATEWAY_URL}/evaluate`,
      init: { method: "POST", body: evaluate_request.body },
    };
    const headers = {
      "content-type": "application/json",
      "MCC-Agent-Signature": evaluate_request.signature,
    };
    expect(await resend(evaluate, headers)).toEqual({
      status: 401,
      detail: "AGENT_SIGNATURE_REPLAYED",
    });
  });

  it("two of three evaluators are not enough where three are required", async () => {
    const down = (url: string) => !url.includes(`:${EVALUATOR_PORTS[2]}/`);
    const out = await signingClient("agent/notify-bot", [], undefined, down).governNotification(
      propose({ correlationId: "corr-sig-two" }),
      "corr-sig-two",
    );
    expect(out.verdict).toBe("ALLOW");
    expect(out.status).toBe("BLOCKED");
    expect(out.executed).toBe(false);
  });

  it("DENY executes nothing", async () => {
    const out = await signingClient("agent/notify-bot").governNotification(
      propose({ channel: "pager" }),
      "corr-sig-deny",
    );
    expect(out.verdict).toBe("DENY");
    expect(out.executed).toBe(false);
  });

  it("ESCALATE executes after approval, by the agent that asked", async () => {
    const proposal = propose(
      { correlationId: "corr-sig-esc" },
      { actor: "agent/unknown", resource: "crm" },
    );
    const agent = signingClient("agent/unknown");
    const pending = await agent.governNotification(proposal, "corr-sig-esc");
    expect(pending.status).toBe("PENDING_APPROVAL");
    const id = pending.approvalRequestId as string;
    const operator = signingClient("agent/unknown", [], OPERATOR_KEY);
    const { mandate } = await operator.approveAsOperator(id, "corr-sig-esc");

    const thief = signingClient("agent/notify-bot");
    const stolen = await thief.executeApprovedNotification(proposal, id, mandate, "corr-sig-esc");
    expect(stolen.executed).toBe(false);
    const done = await agent.executeApprovedNotification(proposal, id, mandate, "corr-sig-esc");
    expect(done.status).toBe("EXECUTED");
  });

  it("one agent's key obtains nothing in another agent's name", async () => {
    const out = await signingClient("agent/unknown").governNotification(
      propose({ correlationId: "corr-sig-other" }),
      "corr-sig-other",
    );
    expect(out.status).toBe("ERROR");
    expect(out.error).toMatch(/AGENT_PRINCIPAL_MISMATCH/);
  });

  it("the real VoltAgent agent runs on its provisioned signing credential", async () => {
    let status = "";
    const { agent } = await buildGovernedAgentFromEnv(signingAgentEnv("agent/notify-bot"), (o) => {
      status = o.status;
    });
    await agent.generateText("Send a confirmation to customer-123 that their order was approved");
    expect(status).toBe("EXECUTED");
  });
});
