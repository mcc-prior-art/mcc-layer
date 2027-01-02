"""MCC core benchmark components, one audit chain per logical shard."""

import json
from mcc_core import (
    AuditLog,
    AuthorityModel,
    DecisionEngine,
    ExecutionGate,
    SigningKey,
    Verdict,
)
from mcc_core.nonce import nonce_registry_from_env
from mcc_core.signing import hash_document
from mcc_core.mandate import RevocationStatus

ACTION = "enable_audit"


class Cycle:
    def __init__(self, root, w, n, cfg, revocations):
        self.base = w * n
        self.n = n
        policy = {
            "mandates": {
                f"agent/{i}": [{"authority": "lab.audit"}]
                for i in range(self.base, self.base + n)
            },
            "policies": [
                dict(
                    action=ACTION,
                    requires="lab.audit",
                    on_mandate="ALLOW",
                    on_violation="DENY",
                    without_mandate="DENY",
                )
            ],
            "default": "DENY",
        }
        self.model = AuthorityModel.from_config(policy)
        digest = hash_document(policy)
        issuer = SigningKey.generate(f"issuer-{w}")
        self.engine = DecisionEngine(
            signing_key=issuer,
            issuer="lab",
            audience="lab",
            policy_id="bench",
            policy_hash=digest,
            token_ttl_seconds=240,
        )
        self.gate = ExecutionGate(
            trusted_keys={issuer.kid: issuer.public_key()},
            audience="lab",
            policy_hash=digest,
            nonce_registry=nonce_registry_from_env(cfg),
        )
        self.revocations = revocations
        self.path = str(root / f"log{w}.jsonl")
        self.audit = AuditLog(self.path)
        self.called = {}

    async def perform(self, agent):
        actor = agent.principal_id
        payload = {"asset": actor}
        decision = self.model.evaluate(identity=actor, action=ACTION, context=payload)
        assert decision.verdict == Verdict.ALLOW and decision.forward_context == payload
        token = self.engine.issue_token(
            verdict=decision.verdict, subject=actor, action=ACTION, payload=payload
        )
        result = await self.gate.verify(
            token, action=ACTION, payload=payload, binding={"sub": actor}
        )
        assert result.allowed, result.reason
        assert (
            await self.revocations.check(agent.credential_id) == RevocationStatus.ACTIVE
        )
        self.audit.append(
            dict(
                actor=actor,
                action=ACTION,
                jti=token["jti"],
                payload_hash=token["payload_hash"],
                result="VERIFIED",
            )
        )
        assert actor not in self.called
        self.called[actor] = token["jti"]  # mock dispatch

    def verify(self):
        assert AuditLog.verify_chain(self.path)
        expected = {
            f"agent/{i}" for i in range(self.base, self.base + self.n) if i % 10
        }
        assert set(self.called) == expected
        with open(self.path) as f:
            for line in f:
                row = json.loads(line)
                assert self.called.pop(row["actor"]) == row["jti"]
        assert not self.called
        return len(expected)
