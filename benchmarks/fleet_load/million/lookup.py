"""Cost of has_credential on separate synthetic signing registries; no network."""

from time import perf_counter_ns
import gc, statistics
from million import entry, emit, AgentCredentialRegistry, Ed25519PrivateKey

for n in [10000, 100000, 1000000]:
    r = AgentCredentialRegistry(
        entry(i, Ed25519PrivateKey.generate().public_key().public_bytes_raw())
        for i in range(n)
    )
    gc.collect()
    for label, idx in [("first", 0), ("middle", n // 2), ("last", n - 1)]:
        cid = f"cred-{idx}"
        assert r.has_credential(cid)
        durations = []
        for _ in range(11):
            a = perf_counter_ns()
            found = r.has_credential(cid)
            durations.append((perf_counter_ns() - a) / 1e6)
            assert found
        emit(
            n=n,
            position=label,
            samples_ms=durations,
            median_ms=statistics.median(durations),
        )
    del r
