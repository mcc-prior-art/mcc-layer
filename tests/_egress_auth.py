"""Real signed decision tokens for tests that call an executor directly.

``signed(executor)`` binds a fresh signing key and issues one real token per
call. The ``authorization=`` a test passes only adds claims to that token."""
from __future__ import annotations

from mcc_core import DecisionEngine, SigningKey
from mcc_core.execution_authorization import ExecutionAuthorizationVerifier

POLICY = "sha256:" + "0" * 64


def engine(key=None, **kw):
    fields = dict(issuer="mcc/test", audience="egress-test", policy_id="p", policy_hash=POLICY)
    return DecisionEngine(signing_key=key or SigningKey.generate("egress-test"), **{**fields, **kw})


def verifier(eng):
    return ExecutionAuthorizationVerifier(
        trusted_keys={eng.signing_key.kid: eng.signing_key.public_key()},
        audience=eng.audience, policy_hash=eng.policy_hash)


class _Signed:
    def __init__(self, executor):
        vars(self).update(_executor=executor, _engine=engine())
        executor.bind_authorization(verifier(self._engine))

    def __setattr__(self, name, value):
        setattr(self._executor, name, value)    # e.g. ``ex.audit = log``

    def __getattr__(self, name):
        return getattr(self._executor, name)

    async def execute(self, action, payload, *, authorization=None, **kw):
        claims = authorization or {}
        token = self._engine.issue_token(
            verdict="ALLOW", subject="agent/test", action=action, payload=payload,
            **{k: claims.get(k) for k in ("actor_id", "transaction_id", "audit_ref")})
        return await self._executor.execute(action, payload, authorization=token, **kw)


def signed(executor):
    return _Signed(executor)
