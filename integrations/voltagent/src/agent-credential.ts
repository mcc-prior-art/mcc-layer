/**
 * V05 (part 2): the ONE per-agent credential this agent process was given.
 *
 * Provisioning (gateway/agent_provisioning.py, run only in the trusted
 * provisioning boundary) writes each agent's credential into that agent's own
 * file -- in the Docker pilots a named volume mounted read-only into that
 * agent's container and no other. This module only READS it.
 *
 * Fail-closed rules:
 *  - a provisioning MAP (MCC_AGENT_API_KEYS) in the agent's environment is
 *    refused outright: an agent must never be handed other principals'
 *    credentials, even to filter them;
 *  - a missing/unreadable/malformed file, unknown or missing fields, or an
 *    empty/padded value is refused;
 *  - the agent's principal comes from the file; a separately configured actor
 *    that differs from it is refused (ambiguous identity).
 *
 * The credential is either a key to sign requests with (request-signing.ts), as
 * in the Docker pilots, or a bearer key, never both. A signing agent also needs
 * the names of the services it signs for: MCC_AGENT_SIGNATURE_AUDIENCE (the
 * gateway) and MCC_QUORUM_SIGNATURE_AUDIENCE (one per evaluator in
 * MCC_QUORUM_URL, both separated by commas).
 *
 * Without MCC_AGENT_CREDENTIAL_FILE the agent uses the tenant's shared key
 * (local development against the in-process test server only). The gateway
 * refuses that key on every identity route (/mandates/execute, /approvals,
 * /approvals/{id}/execute) in its default strict mode.
 */

import { readFileSync } from "node:fs";
import { type AgentSigning, RequestSigner } from "./request-signing.js";

export interface AgentCredential {
  tenantId: string;
  principalId: string;
  credentialId: string;
  /** Exactly one of the two is set. */
  apiKey?: string;
  signer?: RequestSigner;
}

export class AgentCredentialError extends Error {}

export function parseAgentCredential(raw: string): AgentCredential {
  let doc: unknown;
  try {
    doc = JSON.parse(raw);
  } catch {
    throw new AgentCredentialError("agent credential file is not valid JSON (fail-closed)");
  }
  if (doc === null || typeof doc !== "object" || Array.isArray(doc)) {
    throw new AgentCredentialError("agent credential file must be a JSON object (fail-closed)");
  }
  const rec = doc as Record<string, unknown>;
  const proof = "signing_key" in rec ? "signing_key" : "api_key";
  const fields = [proof, "credential_id", "principal_id", "tenant_id"];
  if (Object.keys(rec).length !== fields.length || fields.some((f) => !(f in rec))) {
    throw new AgentCredentialError(
      `agent credential file must contain exactly ${fields.join(", ")} (fail-closed)`,
    );
  }
  for (const f of fields) {
    const v = rec[f];
    if (typeof v !== "string" || v === "" || v !== v.trim()) {
      throw new AgentCredentialError(
        `agent credential field '${f}' is empty or malformed (fail-closed)`,
      );
    }
  }
  const identity = {
    tenantId: rec.tenant_id as string,
    principalId: rec.principal_id as string,
    credentialId: rec.credential_id as string,
  };
  if (proof === "api_key") return { ...identity, apiKey: rec.api_key as string };
  try {
    const signer = new RequestSigner(identity.credentialId, rec.signing_key as string);
    return { ...identity, signer };
  } catch {
    throw new AgentCredentialError(
      "agent credential field 'signing_key' is not an Ed25519 private key (fail-closed)",
    );
  }
}

/** The provisioned credential, or undefined when none is configured. */
export function loadAgentCredential(env: NodeJS.ProcessEnv): AgentCredential | undefined {
  if ((env.MCC_AGENT_API_KEYS ?? "").trim() !== "") {
    throw new AgentCredentialError(
      "MCC_AGENT_API_KEYS must never be given to an agent; provision one credential file " +
        "per agent (MCC_AGENT_CREDENTIAL_FILE) (fail-closed)",
    );
  }
  const path = (env.MCC_AGENT_CREDENTIAL_FILE ?? "").trim();
  if (path === "") return undefined;
  let raw: string;
  try {
    raw = readFileSync(path, "utf8");
  } catch {
    throw new AgentCredentialError("cannot read MCC_AGENT_CREDENTIAL_FILE (fail-closed)");
  }
  return parseAgentCredential(raw);
}

function audience(env: NodeJS.ProcessEnv, name: string): string {
  const value = (env[name] ?? "").trim();
  if (value === "") {
    throw new AgentCredentialError(`this agent signs its requests; ${name} must be set`);
  }
  return value;
}

/**
 * Resolve the actor and its credential for this process. With a provisioned credential the
 * actor IS its principal; a configured actor that differs is refused.
 */
export function resolveAgentIdentity(
  env: NodeJS.ProcessEnv,
  configuredActor: string | undefined,
  defaultActor: string,
): { actor: string; apiKey?: string; signing?: AgentSigning; provisioned: boolean } {
  const cred = loadAgentCredential(env);
  if (cred) {
    if (configuredActor !== undefined && configuredActor !== cred.principalId) {
      throw new AgentCredentialError(
        `configured actor '${configuredActor}' is not this agent's provisioned principal ` +
          `'${cred.principalId}' (fail-closed)`,
      );
    }
    if (cred.signer) {
      const signing = {
        signer: cred.signer,
        gatewayAudience: audience(env, "MCC_AGENT_SIGNATURE_AUDIENCE"),
        evaluatorAudiences: audience(env, "MCC_QUORUM_SIGNATURE_AUDIENCE")
          .split(",")
          .map((name) => name.trim()),
      };
      return { actor: cred.principalId, signing, provisioned: true };
    }
    return { actor: cred.principalId, apiKey: cred.apiKey, provisioned: true };
  }
  return {
    actor: configuredActor ?? defaultActor,
    apiKey: env.MCC_GATEWAY_API_KEY ?? "demo-key",
    provisioned: false,
  };
}
