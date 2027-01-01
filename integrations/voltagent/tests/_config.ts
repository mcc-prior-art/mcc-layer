/** Shared configuration for the integration tests. */

import { tmpdir } from "node:os";
import { join } from "node:path";

export const SKIP_INTEGRATION = process.env.MCC_SKIP_INTEGRATION === "1";

// Fixed loopback ports for the in-process MCC test stack (started by globalSetup).
export const GATEWAY_PORT = Number(process.env.MCC_TEST_GATEWAY_PORT ?? 8911);
export const QUORUM_PORT = Number(process.env.MCC_TEST_QUORUM_PORT ?? 8912);
/** One port per evaluator of the signing agents. */
export const EVALUATOR_PORTS = [1, 2, 3].map((n) => QUORUM_PORT + 10 + n);
export const NOTIFY_PORT = Number(process.env.MCC_TEST_NOTIFY_PORT ?? 8913);

export const GATEWAY_URL = `http://127.0.0.1:${GATEWAY_PORT}`;
export const QUORUM_URL = `http://127.0.0.1:${QUORUM_PORT}`;
export const API_KEY = "demo-key";
export const OPERATOR_KEY = "op-key";
/**
 * V05 (part 2): the per-agent credential `principal` presents on the gateway's
 * identity routes (POST /approvals, /approvals/{id}/execute, /mandates/execute).
 * API_KEY is the tenant's shared key and grants no agent identity there.
 * Mirrors agent_key() in mcc_side/testserver.py.
 */
export function agentKey(principal: string): string {
  return `${API_KEY}::agent::${principal}`;
}
/** Where the test stack's provisioner writes one signing credential per agent. */
export const AGENT_DIR = join(tmpdir(), `mcc-voltagent-agents-${GATEWAY_PORT}`);
/** The environment of the container that is `principal` in the Docker pilots. */
export function signingAgentEnv(principal: string): NodeJS.ProcessEnv {
  return {
    MCC_GATEWAY_URL: GATEWAY_URL,
    MCC_QUORUM_URL: EVALUATOR_PORTS.map((port) => `http://127.0.0.1:${port}`).join(","),
    MCC_AGENT_CREDENTIAL_FILE: join(AGENT_DIR, principal.split("/")[1] ?? "", "credential.json"),
    MCC_AGENT_SIGNATURE_AUDIENCE: "test-gateway",
    MCC_QUORUM_SIGNATURE_AUDIENCE: "test-evaluator-1, test-evaluator-2, test-evaluator-3",
  };
}
export const REPO_ROOT = new URL("../../../", import.meta.url).pathname;
