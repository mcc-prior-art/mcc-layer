/**
 * Sign each request with this agent's own Ed25519 key instead of sending a
 * secret. The TypeScript side of `mcc_client.request_signing`; the server side
 * is `src/mcc_core/agent_signature.py`, which documents the format.
 *
 * A signature covers the receiving deployment, method, path, query and exact
 * body. It is good for one use within seconds, and it states only who is asking.
 */

import { type KeyObject, createHash, createPrivateKey, randomBytes, sign } from "node:crypto";

export const SIGNATURE_HEADER = "MCC-Agent-Signature";
const LIFETIME_SECONDS = 30;

/** Byte-identical to Python's json.dumps(sort_keys, compact, ensure_ascii) for flat claims. */
function canonical(claims: Record<string, string | number>): Buffer {
  const text = JSON.stringify(claims, Object.keys(claims).sort());
  const ascii = text.replace(/[\u007f-\uffff]/g, (c) => {
    return `\\u${c.charCodeAt(0).toString(16).padStart(4, "0")}`;
  });
  return Buffer.from(ascii, "ascii");
}

export class RequestSigner {
  readonly #key: KeyObject;
  readonly #credentialId: string;

  constructor(credentialId: string, signingKeyPem: string) {
    const key = createPrivateKey(signingKeyPem);
    if (key.asymmetricKeyType !== "ed25519") {
      throw new Error("the agent key must be Ed25519");
    }
    this.#key = key;
    this.#credentialId = credentialId;
  }

  /** The signature for exactly this request. Every attempt needs a new one. */
  sign(audience: string, method: string, url: string, body: string): string {
    const { pathname, search } = new URL(url);
    const now = Math.floor(Date.now() / 1000);
    const claims: Record<string, string | number> = {
      typ: "mcc-agent-request/1",
      kid: this.#credentialId,
      aud: audience,
      method,
      target: `${pathname}${search}`,
      body_sha256: `sha256:${createHash("sha256").update(body, "utf8").digest("hex")}`,
      iat: now,
      exp: now + LIFETIME_SECONDS,
      jti: randomBytes(24).toString("base64url"),
    };
    claims.sig = sign(null, canonical(claims), this.#key).toString("base64");
    return canonical(claims).toString("base64").replace(/\+/g, "-").replace(/\//g, "_");
  }
}

/** A signer and the names the services it calls go by. */
export interface AgentSigning {
  signer: RequestSigner;
  gatewayAudience: string;
  /** In the order of the evaluators' URLs. */
  evaluatorAudiences: string[];
}
