"""The external service of the F7 fleet run: records every request a gateway
forwards to it. Its count is the ground truth for "actuations" (plan 5.4,
criterion 1: counted at the external service, not from status strings).

    python -m benchmarks.fleet_validation.recorder --port N
"""

from __future__ import annotations

import argparse
import threading

from fastapi import FastAPI, Request

app = FastAPI()
_lock = threading.Lock()
_records: list = []


@app.get("/health")
def health():
    return {"ok": True}


@app.get("/records")
def records():
    with _lock:
        return {"count": len(_records), "records": list(_records)}


@app.post("/{action}")
async def record(action: str, request: Request):
    body = await request.json()
    with _lock:
        _records.append({"action": action, "payload": body})
        n = len(_records)
    return {"received": True, "receipt": f"r-{n}"}


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", type=int, required=True)
    import uvicorn
    uvicorn.run(app, host="127.0.0.1", port=ap.parse_args().port, log_level="warning",
                access_log=False)
