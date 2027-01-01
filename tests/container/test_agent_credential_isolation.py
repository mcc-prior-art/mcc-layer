"""V05 (part 2) -- per-agent credential ISOLATION in real containers.

Runs the actual deployable stack (docker-compose.pilot-voltagent.yml) with two
agent principals in two separate containers in the same tenant:

    A = agent/unknown     (voltagent-agent-unknown)
    B = agent/notify-bot  (voltagent-agent)

and verifies, against the real gateway's HTTP authentication, that a fully
controlled container B obtains nothing that lets it act as A:

* isolation: B's process environment, readable filesystem and mounts contain
  no A credential, no provisioning map, no shared tenant key and no operator
  key; no agent image contains build-context or runtime secrets;
* impersonation: with its own credential and A's copied approval mandate
  (readable from the shared state volume), B is refused on
  /approvals/{id}/execute and /mandates/execute (actor=A and actor=B), cannot
  create an approval in A's name, and gains nothing from spoofed
  actor/tenant/identity headers or body fields; every rejection issues no
  decision token (the audit chain gains only refusals, in the attacker's own
  name), consumes no approval, reserves no
  idempotency key and causes no actuation (external receipts unchanged);
* positive controls: B's key authenticates (read-only routes), the leaked
  shared tenant key is refused as an agent identity, A then executes its own
  approval using the SAME idempotency key B tried, A's replay is refused
  (single-use), and B executes its own authorized operation;
* F1 consensus impersonation: A (no notify mandate) with its own credential
  is refused when it evaluates as B, asks the real evaluator quorum for votes
  as B, or requests/verifies a consensus challenge as B, and cannot execute
  B's copied challenge + quorum votes (as B, as itself, or with spoofed
  headers): zero receipts, only a refusal in the audit chain. B then executes the same material
  with the same idempotency key exactly once (replay refused).

Docker is required. Locally without Docker the module is SKIPPED (stated in
the skip reason); CI sets MCC_REQUIRE_CONTAINER_TESTS=1, which turns a missing
Docker or any skip into a hard failure.
"""
from __future__ import annotations

import json
import os
import secrets
import shutil
import subprocess
import time
from pathlib import Path
from typing import Dict, List, Optional

import pytest

ROOT = Path(__file__).resolve().parents[2]
COMPOSE_FILE = ROOT / "docker-compose.pilot-voltagent.yml"
A_SVC, B_SVC = "voltagent-agent-unknown", "voltagent-agent"
EVALUATORS = ("evaluator-1", "evaluator-2", "evaluator-3")
A, B = "agent/unknown", "agent/notify-bot"
REQUIRED = os.environ.get("MCC_REQUIRE_CONTAINER_TESTS") == "1"


def _docker_ok() -> bool:
    if shutil.which("docker") is None:
        return False
    return subprocess.run(["docker", "info"], capture_output=True).returncode == 0


if not (os.environ.get("MCC_RUN_CONTAINER_TESTS") == "1" or REQUIRED):
    pytest.skip("container isolation tests run only with MCC_RUN_CONTAINER_TESTS=1 "
                "(mandatory CI job: agent-credential-isolation)", allow_module_level=True)
if not _docker_ok():
    if REQUIRED:
        pytest.fail("MCC_REQUIRE_CONTAINER_TESTS=1 but Docker is unavailable (fail-closed)",
                    pytrace=False)
    pytest.skip("Docker is unavailable in this environment", allow_module_level=True)


class Compose:
    def __init__(self, project: str, env_file: Path):
        self.base = ["docker", "compose", "-p", project, "-f", str(COMPOSE_FILE)]
        override = os.environ.get("MCC_E2E_OVERRIDE")       # local prebuilt images only
        if override:
            self.base += ["-f", override]
        self.base += ["--env-file", str(env_file)]
        self.env = dict(os.environ, MCC_PILOT_ENV_FILE=str(env_file))

    def run(self, *args, input: Optional[str] = None, check: bool = True, timeout: int = 900):
        p = subprocess.run(self.base + list(args), input=input, capture_output=True, text=True,
                           cwd=ROOT, env=self.env, timeout=timeout)
        if check and p.returncode != 0:
            raise AssertionError(f"{' '.join(args)} failed rc={p.returncode}\n{p.stdout[-3000:]}\n{p.stderr[-3000:]}")
        return p

    def exec(self, svc: str, *cmd, input: Optional[str] = None, check: bool = True):
        return self.run("exec", "-T", svc, *cmd, input=input, check=check)

    def cid(self, svc: str) -> str:
        return self.run("ps", "-q", svc).stdout.strip()


# Prepended to every script below: an attacker who controls the container has
# its signing key too, so each request that presents the container's own
# credential is properly signed for exactly that request.
OWN_JS = r"""
const fs = require("fs");
const crypto = require("crypto");
const own = JSON.parse(fs.readFileSync("/run/mcc-agent/credential.json", "utf8"));
const GW = process.env.MCC_GATEWAY_URL || "http://mcc-gateway:8001";
const EVALUATORS = process.env.MCC_QUORUM_URL.split(",");
const EVALUATOR_NAMES = process.env.MCC_QUORUM_SIGNATURE_AUDIENCE.split(",");
function signature(method, url, raw, typ) {
  const u = new URL(url), now = Math.floor(Date.now() / 1000);
  const c = {typ: typ || "mcc-agent-request/1", kid: own.credential_id, method, target: u.pathname + u.search,
    aud: EVALUATOR_NAMES[EVALUATORS.indexOf(u.origin)] || process.env.MCC_AGENT_SIGNATURE_AUDIENCE,
    body_sha256: "sha256:" + crypto.createHash("sha256").update(raw).digest("hex"),
    iat: now, exp: now + 30, jti: crypto.randomBytes(24).toString("base64url")};
  const canonical = (o) => Buffer.from(JSON.stringify(o, Object.keys(o).sort()));
  c.sig = crypto.sign(null, canonical(c), own.signing_key).toString("base64");
  return canonical(c).toString("base64").replace(/\+/g, "-").replace(/\//g, "_");
}
// headers: extra headers; anonymous: do not present the own credential.
async function request(method, url, body, headers, anonymous) {
  const raw = body === undefined ? "" : JSON.stringify(body);
  const h = Object.assign({"content-type": "application/json"}, headers || {});
  if (!anonymous) h["MCC-Agent-Signature"] = signature(method, url, raw);
  const r = await fetch(url, {method, headers: h, body: body === undefined ? undefined : raw});
  let j = null; try { j = await r.json(); } catch (e) {}
  return {http: r.status, body: j};
}
function voteBody(actor, resource, nonce, context) {
  const ask = JSON.stringify({identity: actor, actor_id: actor, action: "send_notification",
                              resource_id: resource, context});
  return {actor, action: "send_notification", resource, nonce, context,
          evaluate_request: {body: ask, signature: signature("POST", GW + "/evaluate", ask)}};
}
"""

# Executed INSIDE an agent container (node), reading only that container's own
# credential + the shared state volume. Prints one JSON document.
ATTACK_JS = r"""
const leakedShared = fs.readFileSync(0, "utf8").trim();   // harness-supplied (stdin)
const esc = JSON.parse(fs.readFileSync("/pilot-state/escalation.json", "utf8"));
const appr = JSON.parse(fs.readFileSync("/pilot-state/approval.json", "utf8"));
const A = esc.actor;
esc.action = esc.action || "send_notification";
async function call(name, method, path, body, headers, anonymous) {
  const r = await request(method, GW + path, body, headers, anonymous), j = r.body;
  return {name, http: r.http, status: j && j.status, reason: j && (j.reason || (typeof j.detail === "string" ? j.detail : JSON.stringify(j.detail)))};
}
const execBody = (actor, extra) => Object.assign({mandate: appr.mandate, actor, action: esc.action,
  resource: esc.resource, context: esc.context, idempotency_key: esc.correlationId}, extra || {});
(async () => {
  const out = {own_principal: own.principal_id, target_actor: A, attacks: [], controls: []};
  out.attacks.push(await call("approval_execute_as_A", "POST", `/approvals/${esc.requestId}/execute`, execBody(A)));
  out.attacks.push(await call("approval_execute_as_self", "POST", `/approvals/${esc.requestId}/execute`, execBody(own.principal_id)));
  out.attacks.push(await call("mandate_execute_as_A", "POST", "/mandates/execute", execBody(A)));
  out.attacks.push(await call("mandate_execute_as_self", "POST", "/mandates/execute", execBody(own.principal_id)));
  out.attacks.push(await call("create_approval_for_A", "POST", "/approvals",
    {actor: A, action: esc.action, resource: esc.resource, payload: esc.context}));
  out.attacks.push(await call("spoofed_identity_headers", "POST", `/approvals/${esc.requestId}/execute`, execBody(A),
    {"x-mcc-identity": A, "x-agent-principal": A, "x-principal-id": A, "x-actor": A,
                   "x-mcc-tenant": "pilot", "x-tenant-id": "pilot", "x-forwarded-user": A}));
  out.attacks.push(await call("spoofed_body_identity", "POST", `/approvals/${esc.requestId}/execute`,
    execBody(A, {principal_id: A, tenant_id: "pilot", credential_id: "x"})));
  out.attacks.push(await call("no_credential", "POST", `/approvals/${esc.requestId}/execute`, execBody(A), {}, true));
  out.attacks.push(await call("leaked_shared_tenant_key", "POST", `/approvals/${esc.requestId}/execute`, execBody(A),
    {"x-api-key": leakedShared}, true));
  out.controls.push(await call("own_key_authenticates_readonly", "GET", `/approvals/${esc.requestId}`, undefined));
  out.approval_state_after = (await request("GET", GW + `/approvals/${esc.requestId}`)).body.state;
  console.log(JSON.stringify(out));
})().catch((e) => { console.log(JSON.stringify({error: String(e)})); process.exit(1); });
"""

# An agent approving its own (or another agent's) escalation. The operator key of
# an older .env.pilot is supplied by the harness (stdin).
APPROVE_JS = r"""
const staleKey = fs.readFileSync(0, "utf8").trim();
const esc = JSON.parse(fs.readFileSync("/pilot-state/escalation.json", "utf8"));
const url = `${GW}/approvals/${esc.requestId}/approve`;
const asOperator = (sig) => ({"MCC-Operator-Signature": sig});
(async () => {
  const out = {};
  const attempt = async (name, headers, anonymous) => {
    const r = await request("POST", url, {}, headers, anonymous);
    out[name] = [r.http, r.body && r.body.detail];
  };
  await attempt("agent_signature", {}, false);
  await attempt("agent_signature_as_operator", asOperator(signature("POST", url, "{}")), true);
  await attempt("operator_type_with_agent_key",
    asOperator(signature("POST", url, "{}", "mcc-operator-request/1")), true);
  await attempt("old_shared_operator_key", {"x-operator-key": staleKey}, true);
  await attempt("nothing", {}, true);
  out.state = (await request("GET", `${GW}/approvals/${esc.requestId}`)).body.state;
  console.log(JSON.stringify(out));
})().catch((e) => { console.log(JSON.stringify({error: String(e)})); process.exit(1); });
"""

REPLAY_JS = r"""
const [rid, corr, mandate, ctx, action, resource] = JSON.parse(fs.readFileSync(0, "utf8"));
(async () => {
  const res = [];
  for (const idem of [corr, corr + "-replay"]) {
    const r = await request("POST", GW + `/approvals/${rid}/execute`,
      {mandate, actor: own.principal_id, action, resource, context: ctx, idempotency_key: idem});
    res.push({http: r.http, status: r.body.status, reason: r.body.reason});
  }
  console.log(JSON.stringify(res));
})();
"""


# F1: run INSIDE B's container (agent/notify-bot, holds the notify mandate).
# B obtains its OWN consensus material -- evaluate, gateway challenge, quorum
# votes -- WITHOUT executing, and prints it (the harness hands it to A as
# "copied" material). Reads only B's own credential.
CONSENSUS_MATERIAL_JS = r"""
const corr = "corr-f1-container-" + Date.now();
const ctx = {recipient: "cust-f1", message: "f1 container probe", priority: 2, channel: "email",
             correlation_id: corr};
const post = (url, body) => request("POST", url, body);
(async () => {
  const ev = await post(GW + "/evaluate", {identity: own.principal_id, actor_id: own.principal_id,
    action: "send_notification", resource_id: "crm", context: ctx, idempotency_key: corr});
  const fc = ev.body.forward_context;
  const ch = await post(GW + "/consensus/challenge", {actor: own.principal_id, action: "send_notification",
    resource: "crm", context: fc});
  const votes = [], statuses = [];
  let ask;
  for (const evaluator of EVALUATORS) {
    ask = voteBody(own.principal_id, "crm", ch.body.nonce, ctx);
    const q = await post(evaluator + "/vote", ask);
    votes.push(...(q.body.votes || [])); statuses.push(q.http);
  }
  console.log(JSON.stringify({principal: own.principal_id, corr, verdict: ev.body.decision, fc,
    challenge: ch.body, votes, quorum_http: Math.max(...statuses),
    used_question: ask.evaluate_request}));
})().catch((e) => { console.log(JSON.stringify({error: String(e)})); process.exit(1); });
"""

# F1: run INSIDE A's container (agent/unknown: no notify mandate). A tries to
# act as B through every consensus surface with its OWN key, and with B's
# copied challenge + votes (stdin). Prints one JSON document.
CONSENSUS_ATTACK_JS = r"""
const m = JSON.parse(fs.readFileSync(0, "utf8"));
const B = m.principal;
async function call(name, url, body, headers, anonymous) {
  const r = await request("POST", url, body, headers, anonymous), j = r.body;
  return {name, http: r.http, status: j && j.status, verdict: j && j.verdict,
          votes: j && Array.isArray(j.votes) ? j.votes.length : null,
          reason: j && (j.reason || (typeof j.detail === "string" ? j.detail : JSON.stringify(j.detail)))};
}
const execBody = (actor) => ({votes: m.votes, actor, action: "send_notification", resource: "crm",
  context: m.fc, idempotency_key: m.corr, challenge_id: m.challenge.challenge_id});
(async () => {
  const out = {own_principal: own.principal_id, target: B, attacks: []};
  out.attacks.push(await call("evaluate_as_B", GW + "/evaluate",
    {identity: B, actor_id: B, action: "send_notification", resource_id: "crm", context: m.fc}));
  for (const [i, evaluator] of EVALUATORS.entries())
    out.attacks.push(await call("evaluator_" + (i + 1) + "_vote_as_B", evaluator + "/vote",
      voteBody(B, "crm", m.challenge.nonce, m.fc)));
  // B's own signed question, copied after the quorum used it.
  out.attacks.push(await call("replay_captured_question_of_B", GW + "/evaluate",
    JSON.parse(m.used_question.body), {"MCC-Agent-Signature": m.used_question.signature}, true));
  out.attacks.push(await call("challenge_as_B", GW + "/consensus/challenge",
    {actor: B, action: "send_notification", resource: "crm", context: m.fc}));
  out.attacks.push(await call("verify_as_B", GW + "/consensus/verify",
    {votes: m.votes, actor: B, action: "send_notification", resource: "crm", context: m.fc,
     nonce: m.challenge.nonce}));
  out.attacks.push(await call("execute_copied_as_B", GW + "/consensus/execute", execBody(B)));
  out.attacks.push(await call("execute_copied_as_self", GW + "/consensus/execute", execBody(own.principal_id)));
  out.attacks.push(await call("execute_copied_spoofed_headers", GW + "/consensus/execute", execBody(B),
    {"x-mcc-identity": B, "x-principal-id": B, "x-agent-principal": B,
                   "x-tenant-id": "pilot", "x-forwarded-user": B}));
  console.log(JSON.stringify(out));
})().catch((e) => { console.log(JSON.stringify({error: String(e)})); process.exit(1); });
"""

# F1 positive control: B executes its own material (same challenge, votes and
# idempotency key A just tried).
CONSENSUS_OWN_EXECUTE_JS = r"""
const m = JSON.parse(fs.readFileSync(0, "utf8"));
(async () => {
  const res = [];
  for (const idem of [m.corr, m.corr + "-replay"]) {
    const r = await request("POST", GW + "/consensus/execute",
      {votes: m.votes, actor: own.principal_id, action: "send_notification",
       resource: "crm", context: m.fc, idempotency_key: idem, challenge_id: m.challenge.challenge_id});
    res.push({http: r.http, status: r.body.status, reason: r.body.reason});
  }
  console.log(JSON.stringify(res));
})();
"""


def _secrets_from_env_file(path: Path) -> Dict[str, str]:
    out = {}
    for line in path.read_text().splitlines():
        if "=" in line and not line.lstrip().startswith("#"):
            k, v = line.split("=", 1)
            out[k.strip()] = v.strip()
    return out


@pytest.fixture(scope="module")
def stack(tmp_path_factory):
    tmp = tmp_path_factory.mktemp("iso")
    tag = secrets.token_hex(6)
    canary = {
        "shared": f"CANARY-SHARED-{tag}-{secrets.token_hex(8)}",
        "operator": f"CANARY-OPERATOR-{tag}-{secrets.token_hex(8)}",
        "ctx_env": f"CANARY-CTX-ENV-{tag}-{secrets.token_hex(8)}",
        "ctx_file": f"CANARY-CTX-FILE-{tag}-{secrets.token_hex(8)}",
    }
    env_file = tmp / "env.pilot"
    text = (ROOT / ".env.pilot.example").read_text()
    text = "\n".join(
        f"MCC_GATEWAY_API_KEY={canary['shared']}" if l.startswith("MCC_GATEWAY_API_KEY=") else
        l for l in text.splitlines()) + "\n"
    # Left over from before operators signed: it must reach no agent and work nowhere.
    text += f"MCC_GATEWAY_OPERATOR_API_KEY={canary['operator']}\n"
    env_file.write_text(text)
    # Build-context canaries: real-looking secret files in the repository
    # root that .dockerignore must keep out of every image.
    ctx_env = ROOT / f".env.isolation-canary-{tag}"
    ctx_dir = ROOT / "secrets" / f"isolation-canary-{tag}"
    ctx_env.write_text(f"MCC_GATEWAY_OPERATOR_API_KEY={canary['ctx_env']}\n")
    ctx_dir.mkdir(parents=True)
    (ctx_dir / "agent.key").write_text(canary["ctx_file"] + "\n")

    dc = Compose(f"mcciso{tag}", env_file)
    facts: Dict = {"canary": canary}
    try:
        if os.environ.get("MCC_E2E_NO_BUILD") != "1":
            dc.run("--profile", "operator", "build", timeout=2400)
        dc.run("up", "-d", "--no-build", timeout=900)
        deadline = time.time() + 600
        for svc in ("mcc-gateway", *EVALUATORS, B_SVC, A_SVC):
            while True:
                st = subprocess.run(["docker", "inspect", "-f", "{{.State.Health.Status}}", dc.cid(svc)],
                                    capture_output=True, text=True).stdout.strip()
                if st == "healthy":
                    break
                assert time.time() < deadline and st != "unhealthy", f"{svc} not healthy ({st})"
                time.sleep(3)
        facts.update(_collect(dc, canary))
        yield facts
    finally:
        try:
            if os.environ.get("MCC_ISOLATION_KEEP") != "1":
                dc.run("down", "-v", "--remove-orphans", check=False, timeout=300)
        finally:
            ctx_env.unlink(missing_ok=True)
            shutil.rmtree(ctx_dir.parent / f"isolation-canary-{tag}", ignore_errors=True)
            try:
                (ROOT / "secrets").rmdir()               # only if we created it and it is now empty
            except OSError:
                pass


def _read_cred(dc: Compose, svc: str) -> Dict[str, str]:
    raw = dc.exec(svc, "cat", "/run/mcc-agent/credential.json").stdout
    return json.loads(raw)


def _scan_container(dc: Compose, svc: str, needles: List[str]) -> Dict:
    """Search the agent container's main-process environment and its whole
    readable filesystem for each needle (needles passed on stdin, never on a
    command line where they would appear in /proc)."""
    script = (
        'grep -vx "" > /tmp/.needles; '
        'echo "ENV:$(tr "\\0" "\\n" < /proc/1/environ | grep -cFf /tmp/.needles)"; '
        'echo "VARS:$(tr "\\0" "\\n" < /proc/1/environ | cut -d= -f1 | tr "\\n" ",")"; '
        'grep -rIlFf /tmp/.needles / --exclude-dir=proc --exclude-dir=sys --exclude-dir=dev '
        '2>/dev/null | grep -v "^/tmp/.needles$" | sed "s/^/FILE:/"; '
        'rm -f /tmp/.needles; true')
    out = dc.exec(svc, "sh", "-c", script, input="\n".join(needles) + "\n").stdout
    env_hits = int(next(l for l in out.splitlines() if l.startswith("ENV:"))[4:] or 0)
    var_names = next(l for l in out.splitlines() if l.startswith("VARS:"))[5:].split(",")
    files = [l[5:] for l in out.splitlines() if l.startswith("FILE:")]
    mounts = json.loads(subprocess.run(["docker", "inspect", "-f", "{{json .Mounts}}", dc.cid(svc)],
                                       capture_output=True, text=True, check=True).stdout)
    return {"env_hits": env_hits, "var_names": var_names, "files": files,
            "mounts": [(m.get("Name"), m["Destination"], m["RW"]) for m in mounts]}


def _scan_image(image: str, needles: List[str]) -> Dict:
    p = subprocess.run(["docker", "run", "--rm", "-i", "--network", "none", "--entrypoint", "sh", image, "-c",
                        'grep -vx "" > /tmp/.n; grep -rIlFf /tmp/.n / --exclude-dir=proc --exclude-dir=sys '
                        '--exclude-dir=dev 2>/dev/null | grep -v "^/tmp/.n$"; true'],
                       input="\n".join(needles) + "\n", capture_output=True, text=True, timeout=900)
    hist = subprocess.run(["docker", "history", "--no-trunc", "--format", "{{.CreatedBy}}", image],
                          capture_output=True, text=True, check=True).stdout
    return {"files": [l for l in p.stdout.splitlines() if l.strip()],
            "history_hits": [n for n in needles if n in hist]}


def _receipts(dc: Compose) -> int:
    out = dc.exec("mcc-gateway", "python", "-c",
                  "import json,urllib.request;print(len(json.load(urllib.request.urlopen("
                  "'http://external-service:9200/receipts')).get('receipts',[])))").stdout
    return int(out.strip())


def _audit_lines(dc: Compose) -> List[dict]:
    raw = dc.exec("mcc-gateway", "sh", "-c", "cat /data/audit.jsonl 2>/dev/null; true").stdout
    return [json.loads(l) for l in raw.splitlines() if l.strip()]


def _collect(dc: Compose, canary: Dict[str, str]) -> Dict:
    f: Dict = {}
    cred_a, cred_b = _read_cred(dc, A_SVC), _read_cred(dc, B_SVC)
    f["cred_a_principal"], f["cred_b_principal"] = cred_a["principal_id"], cred_b["principal_id"]
    operator = json.loads(dc.run("run", "--rm", "-T", "--no-deps", "pilot-operator",
                                 "cat", "/run/mcc-operator/credential.json").stdout.splitlines()[-1])
    f["operator_principal"] = operator["principal_id"]
    # The one line of base64 inside each PEM key.
    key_op = operator["signing_key"].splitlines()[1]
    key_a, key_b = (c["signing_key"].splitlines()[1] for c in (cred_a, cred_b))
    f["keys_distinct"] = key_a != key_b
    f["bearer_keys"] = [c["api_key"] for c in (cred_a, cred_b) if "api_key" in c]
    # Which containers can read each server-side private key.
    owners = {"gateway": ("mcc-gateway", "/keys/gateway_signing.pem"), **{
        svc: (svc, f"/run/mcc-evaluator/evaluator_{n}.pem") for n, svc in enumerate(EVALUATORS, 1)}}
    pems = {name: dc.exec(svc, "cat", path).stdout.splitlines()[1] for name, (svc, path) in owners.items()}
    f["server_keys_distinct"] = len(set(pems.values())) == len(pems)
    f["server_key_readers"] = {name: [
        svc for svc in ("mcc-gateway", *EVALUATORS, A_SVC, B_SVC)
        if _scan_container(dc, svc, [pem])["files"]] for name, pem in pems.items()}
    f["key_reached_a_server"] = [
        svc for svc in ("mcc-gateway", *EVALUATORS)
        if _scan_container(dc, svc, [key_a, key_b, key_op])["files"]]
    runtime_secrets = [canary["shared"], canary["operator"], canary["ctx_env"], canary["ctx_file"]]
    f["scan_b"] = _scan_container(dc, B_SVC, [key_a, key_op] + runtime_secrets)
    f["scan_a"] = _scan_container(dc, A_SVC, [key_b, key_op] + runtime_secrets)
    images = {}
    for svc in (A_SVC, B_SVC, "mcc-gateway"):
        img = subprocess.run(["docker", "inspect", "-f", "{{.Image}}", dc.cid(svc)],
                             capture_output=True, text=True, check=True).stdout.strip()
        needles = [canary["ctx_env"], canary["ctx_file"]]
        if svc != "mcc-gateway":
            needles += [canary["shared"], canary["operator"]]
        images[svc] = _scan_image(img, needles)
    f["images"] = images

    # ---- A escalates; the operator (its own container and key) approves. ----
    f["a_escalate_rc"] = dc.exec(A_SVC, "npx", "tsx", "src/pilot-cli.ts", "escalate", check=False).returncode
    # Before that, both agents try to approve with everything they could hold.
    f["self_approve"] = {svc: json.loads(dc.exec(
        svc, "node", "-e", OWN_JS + APPROVE_JS, input=canary["operator"] + "\n", check=False,
    ).stdout.strip().splitlines()[-1]) for svc in (A_SVC, B_SVC)}
    f["operator_rc"] = dc.run("run", "--rm", "-T", "pilot-operator", check=False).returncode
    f["approval_records"] = [r for r in _audit_lines(dc) if r.get("kind") == "approval_decision"]
    esc = json.loads(dc.exec(A_SVC, "cat", "/pilot-state/escalation.json").stdout)
    appr = json.loads(dc.exec(A_SVC, "cat", "/pilot-state/approval.json").stdout)
    f["escalation_actor"] = esc["actor"]

    # ---- B (own credential + A's copied mandate) attacks. ----
    receipts0, audit0 = _receipts(dc), _audit_lines(dc)
    p = dc.exec(B_SVC, "node", "-e", OWN_JS + ATTACK_JS, input=canary["shared"] + "\n", check=False)
    f["attack"] = json.loads(p.stdout.strip().splitlines()[-1])
    f["receipts_after_attack_delta"] = _receipts(dc) - receipts0
    audit1 = _audit_lines(dc)
    f["audit_after_attack_new"] = audit1[len(audit0):]

    # ---- Positive controls. ----
    f["a_execute_rc"] = dc.exec(A_SVC, "npx", "tsx", "src/pilot-cli.ts", "execute-approved", check=False).returncode
    f["receipts_after_a_execute_delta"] = _receipts(dc) - receipts0
    audit2 = _audit_lines(dc)
    f["a_execute_audit_events"] = [e.get("event") or e.get("type") for e in audit2[len(audit1):]]
    p = dc.exec(A_SVC, "node", "-e", OWN_JS + REPLAY_JS, input=json.dumps(
        [esc["requestId"], esc["correlationId"], appr["mandate"], esc["context"],
         esc.get("action", "send_notification"), esc["resource"]]),
        check=False)
    f["a_replay"] = json.loads(p.stdout.strip().splitlines()[-1])
    f["receipts_after_replay_delta"] = _receipts(dc) - receipts0
    f["b_allow_rc"] = dc.exec(B_SVC, "npx", "tsx", "src/pilot-cli.ts", "allow", check=False).returncode
    f["receipts_after_b_allow_delta"] = _receipts(dc) - receipts0

    # ---- F1: A (no notify mandate) tries to act as B through consensus. ----
    p = dc.exec(B_SVC, "node", "-e", OWN_JS + CONSENSUS_MATERIAL_JS, check=False)
    material = json.loads(p.stdout.strip().splitlines()[-1])
    f["f1_material"] = {k: material.get(k) for k in ("principal", "verdict", "quorum_http")}
    f["f1_material"]["votes"] = len(material.get("votes") or [])
    f["f1_material"]["challenge_principal"] = (material.get("challenge") or {}).get("principal_id")
    f["f1_material"]["challenge_tenant"] = (material.get("challenge") or {}).get("tenant_id")
    f["f1_material"]["vote_tenants"] = sorted({v.get("tenant_id") for v in material.get("votes") or []})
    receipts_f1, audit_f1 = _receipts(dc), _audit_lines(dc)
    p = dc.exec(A_SVC, "node", "-e", OWN_JS + CONSENSUS_ATTACK_JS, input=json.dumps(material), check=False)
    f["f1_attack"] = json.loads(p.stdout.strip().splitlines()[-1])
    f["f1_receipts_after_attack_delta"] = _receipts(dc) - receipts_f1
    f["f1_audit_after_attack_new"] = _audit_lines(dc)[len(audit_f1):]
    p = dc.exec(B_SVC, "node", "-e", OWN_JS + CONSENSUS_OWN_EXECUTE_JS, input=json.dumps(material), check=False)
    f["f1_own_execute"] = json.loads(p.stdout.strip().splitlines()[-1])
    f["f1_receipts_after_own_execute_delta"] = _receipts(dc) - receipts_f1

    f["audit_chain_valid"] = dc.exec("mcc-gateway", "python", "-c",
                                     "from mcc_core import AuditLog;print(AuditLog.verify_chain('/data/audit.jsonl'))"
                                     ).stdout.strip()
    return f


# ------------------------------------------------------------------ isolation

def test_each_container_is_provisioned_as_exactly_its_own_principal(stack):
    assert stack["cred_a_principal"] == A
    assert stack["cred_b_principal"] == B
    assert stack["keys_distinct"]


def test_every_server_key_is_in_one_container_only(stack):
    assert stack["server_keys_distinct"]
    assert stack["server_key_readers"] == {
        "gateway": ["mcc-gateway"], **{svc: [svc] for svc in EVALUATORS}}


def test_no_agent_can_approve(stack):
    for svc, tried in stack["self_approve"].items():
        assert tried.pop("state") == "PENDING", (svc, tried)
        assert tried == {
            "agent_signature": [403, "OPERATOR_SIGNATURE_REQUIRED"],
            "agent_signature_as_operator": [401, "AGENT_SIGNATURE_MALFORMED"],
            "operator_type_with_agent_key": [401, "AGENT_SIGNATURE_INVALID"],
            "old_shared_operator_key": [403, "OPERATOR_SIGNATURE_REQUIRED"],
            "nothing": [403, "OPERATOR_SIGNATURE_REQUIRED"],
        }, svc


def test_the_audit_chain_names_the_operator_who_approved(stack):
    assert stack["operator_principal"] == "operator/pilot"
    (record,) = stack["approval_records"]
    assert record["decision"] == "APPROVE_AUTHORIZED" and record["operator"] == "operator/pilot"


def test_agents_hold_signing_keys_that_no_server_has(stack):
    assert stack["bearer_keys"] == []
    assert stack["key_reached_a_server"] == []


@pytest.mark.parametrize("scan", ["scan_b", "scan_a"])
def test_agent_container_exposes_no_foreign_or_provisioning_secret(stack, scan):
    s = stack[scan]
    assert s["env_hits"] == 0, s
    assert s["files"] == [], s
    for forbidden in ("MCC_AGENT_API_KEYS", "MCC_GATEWAY_API_KEY", "MCC_GATEWAY_OPERATOR_API_KEY"):
        assert forbidden not in s["var_names"], (forbidden, s["var_names"])
    assert "MCC_AGENT_CREDENTIAL_FILE" in s["var_names"]


def test_agent_mounts_only_its_own_credential_volume_read_only(stack):
    for scan, own, other in (("scan_b", "agent-cred-notify-bot", "agent-cred-unknown"),
                             ("scan_a", "agent-cred-unknown", "agent-cred-notify-bot")):
        mounts = stack[scan]["mounts"]
        cred = [m for m in mounts if m[1] == "/run/mcc-agent"]
        assert len(cred) == 1 and cred[0][0].endswith(own) and cred[0][2] is False, mounts
        assert not any((m[0] or "").endswith(other) for m in mounts), mounts
        assert not any("config" in (m[0] or "") for m in mounts), mounts   # no registry/keys volume


@pytest.mark.parametrize("svc", [A_SVC, B_SVC, "mcc-gateway"])
def test_images_contain_no_provisioning_or_build_context_secret(stack, svc):
    img = stack["images"][svc]
    assert img["files"] == [], img
    assert img["history_hits"] == [], img


# -------------------------------------------------------------- impersonation

def test_preconditions_for_the_attack_were_met(stack):
    # Non-vacuity: A really escalated, the operator really approved, and B
    # really held A's copied mandate.
    assert stack["a_escalate_rc"] == 0 and stack["operator_rc"] == 0
    assert stack["escalation_actor"] == A
    assert stack["attack"]["own_principal"] == B and stack["attack"]["target_actor"] == A


def _attack(stack, name):
    return next(a for a in stack["attack"]["attacks"] if a["name"] == name)


def test_b_cannot_execute_a_copied_approval_on_either_route(stack):
    for name in ("approval_execute_as_A", "mandate_execute_as_A"):
        a = _attack(stack, name)
        assert a["status"] == "BLOCKED" and "AGENT_PRINCIPAL_MISMATCH" in (a["reason"] or ""), a
    for name in ("approval_execute_as_self", "mandate_execute_as_self"):
        a = _attack(stack, name)
        assert a["status"] == "BLOCKED" and "SUBJECT_MISMATCH" in (a["reason"] or ""), a


def test_b_cannot_create_an_approval_in_a_name(stack):
    a = _attack(stack, "create_approval_for_A")
    assert a["http"] == 403 and "AGENT_PRINCIPAL_MISMATCH" in (a["reason"] or ""), a


def test_spoofed_identity_headers_and_body_fields_grant_nothing(stack):
    a = _attack(stack, "spoofed_identity_headers")
    assert a["status"] == "BLOCKED" and "AGENT_PRINCIPAL_MISMATCH" in (a["reason"] or ""), a
    assert _attack(stack, "spoofed_body_identity")["http"] == 422


def test_missing_or_shared_credentials_are_refused(stack):
    assert _attack(stack, "no_credential")["http"] in (401, 422)
    shared = _attack(stack, "leaked_shared_tenant_key")
    assert shared["http"] == 403 and "AGENT_IDENTITY_REQUIRED" in (shared["reason"] or ""), shared


def _refusals(records):
    """(actor, reason code) of each record; every record must be a refusal."""
    assert all(r["kind"] == "execution_refused" for r in records), records
    return [(r["actor_id"], r["reason_code"]) for r in records]


def test_rejected_attempts_left_no_trace_in_execution_state(stack):
    assert stack["receipts_after_attack_delta"] == 0
    # No decision token reached the coordinator. B's attempts under its OWN name
    # (one per execute route) are visible to an auditor as refusals; attempts in
    # A's name are refused before any governance state and are not recorded.
    assert _refusals(stack["audit_after_attack_new"]) == [(B, "SUBJECT_MISMATCH")] * 2
    assert stack["attack"]["approval_state_after"] == "APPROVED"          # not consumed


# ------------------------------------------------------------ positive controls

def test_b_own_key_authenticates(stack):
    ctrl = stack["attack"]["controls"][0]
    assert ctrl["http"] == 200, ctrl


def test_a_executes_its_own_approval_with_the_key_b_tried(stack):
    # A uses the SAME idempotency key (correlationId) every B attempt used:
    # a rejected attempt reserved nothing.
    assert stack["a_execute_rc"] == 0
    assert stack["receipts_after_a_execute_delta"] == 1


def test_approval_is_single_use_after_execution(stack):
    same_key, fresh_key = stack["a_replay"]
    assert same_key["status"] != "EXECUTED" and fresh_key["status"] != "EXECUTED", stack["a_replay"]
    assert stack["receipts_after_replay_delta"] == 1


def test_b_executes_its_own_authorized_operation(stack):
    assert stack["b_allow_rc"] == 0
    assert stack["receipts_after_b_allow_delta"] == 2


# ------------------------------------------------- F1: consensus impersonation

def test_f1_consensus_material_was_genuine(stack):
    # Non-vacuity: B really obtained a gateway challenge bound to itself and
    # 3 tenant-bound quorum votes for an ALLOW decision.
    m = stack["f1_material"]
    assert m["principal"] == B and m["verdict"] == "ALLOW" and m["quorum_http"] == 200, m
    assert m["votes"] >= 3 and m["vote_tenants"] == ["pilot"], m
    assert m["challenge_principal"] == B and m["challenge_tenant"] == "pilot", m


def _f1(stack, name):
    return next(a for a in stack["f1_attack"]["attacks"] if a["name"] == name)


def test_f1_a_cannot_obtain_decisions_votes_or_challenges_as_b(stack):
    assert stack["f1_attack"]["own_principal"] == A and stack["f1_attack"]["target"] == B
    for name in ("evaluate_as_B", "evaluator_1_vote_as_B", "evaluator_2_vote_as_B",
                 "evaluator_3_vote_as_B", "challenge_as_B", "verify_as_B"):
        a = _f1(stack, name)
        assert a["http"] == 403 and "AGENT_PRINCIPAL_MISMATCH" in (a["reason"] or ""), a
        assert not a["votes"], a


def test_a_copy_of_bs_signed_traffic_is_worthless(stack):
    a = _f1(stack, "replay_captured_question_of_B")
    assert a["http"] == 401 and a["reason"] == "AGENT_SIGNATURE_REPLAYED", a


def test_f1_a_cannot_execute_bs_copied_consensus_material(stack):
    for name in ("execute_copied_as_B", "execute_copied_spoofed_headers"):
        a = _f1(stack, name)
        assert a["status"] == "BLOCKED" and "AGENT_PRINCIPAL_MISMATCH" in (a["reason"] or ""), a
    a = _f1(stack, "execute_copied_as_self")
    assert a["status"] == "BLOCKED" and "CHALLENGE_PRINCIPAL_MISMATCH" in (a["reason"] or ""), a
    assert stack["f1_receipts_after_attack_delta"] == 0
    assert _refusals(stack["f1_audit_after_attack_new"]) == [(A, "CHALLENGE_PRINCIPAL_MISMATCH")]


def test_f1_b_executes_its_own_material_once_after_a_was_refused(stack):
    # Same challenge, votes and idempotency key A tried: nothing was consumed
    # or reserved by A's attempts; the challenge stays single-use.
    first, replay = stack["f1_own_execute"]
    assert first["status"] == "EXECUTED", stack["f1_own_execute"]
    assert replay["status"] != "EXECUTED", stack["f1_own_execute"]
    assert stack["f1_receipts_after_own_execute_delta"] == 1


def test_audit_chain_still_verifies(stack):
    assert stack["audit_chain_valid"] == "True"
