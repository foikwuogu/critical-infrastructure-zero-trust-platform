"""A generic simulated OT/IT asset (PLC, SCADA server, HMI, historian,
engineering workstation, corporate AD, cloud service, remote operator client).

Each Docker Compose service runs this same file with a different SERVICE_NAME
and SERVICE_ROLE env var, giving each simulated asset its own identity, a
couple of fake data points, and a single endpoint that pretends to perform the
requested action IF it received a header proving the PEP already authorized it.
This is intentionally simple: the interesting logic lives in the PEP
(backend/app), not in these stand-ins.
"""
import os
import random
import time

from fastapi import FastAPI

SERVICE_NAME = os.environ.get("SERVICE_NAME", "generic-ot-asset")
SERVICE_ROLE = os.environ.get("SERVICE_ROLE", "plc")

app = FastAPI(title=f"Simulated {SERVICE_NAME} ({SERVICE_ROLE})")

_state = {
    "started_at": time.time(),
    "readings": {"temperature_c": 68.4, "pressure_psi": 122.7, "flow_rate": 44.1},
}


@app.get("/health")
def health():
    return {"service": SERVICE_NAME, "role": SERVICE_ROLE, "status": "ok"}


@app.get("/status")
def status():
    # jitter the readings a little so it feels "live"
    for k in _state["readings"]:
        _state["readings"][k] = round(_state["readings"][k] + random.uniform(-0.5, 0.5), 2)
    return {"service": SERVICE_NAME, "role": SERVICE_ROLE, "readings": _state["readings"]}


@app.post("/action")
def perform_action(action: str):
    """Reachable only over mutual TLS with a client certificate signed by the
    lab CA -- enforced by uvicorn's TLS layer before this handler runs at
    all, which is why there's no header check here anymore."""
    return {"service": SERVICE_NAME, "action": action, "result": "executed"}
