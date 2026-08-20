"""Thin client for Open Policy Agent (OPA), with a local fallback so the
service is runnable without a live OPA container (e.g. in unit tests)."""
import os
import httpx

OPA_URL = os.environ.get("OPA_URL", "http://opa:8181/v1/data/ztp/access/decision")


def evaluate_policy(risk_score: float, context: dict, factors: dict) -> dict:
    payload = {
        "input": {
            "risk_score": risk_score,
            "zone": context.get("zone"),
            "resource": context.get("resource"),
            "action": context.get("action"),
            "privilege_level": context.get("privilege_level"),
            "device_posture": context.get("device_posture", {}),
            "factors": factors,
        }
    }
    try:
        with httpx.Client(timeout=1.5) as client:
            resp = client.post(OPA_URL, json=payload)
            resp.raise_for_status()
            return resp.json().get("result", _local_fallback(risk_score, context))
    except Exception:
        # OPA not reachable (e.g. running outside Docker Compose) - use the
        # identical logic mirrored locally so the API still works end-to-end.
        return _local_fallback(risk_score, context)


def _local_fallback(risk_score: float, context: dict) -> dict:
    zone = context.get("zone")
    resource = context.get("resource", "")
    privilege_level = context.get("privilege_level", "operator")
    action = context.get("action", "read")

    # Hard rule: privilege escalation is blocked regardless of risk score.
    if resource.startswith("engineering_ws") and privilege_level == "operator":
        return {"decision": "BLOCK", "reason": "privilege_escalation: operator requested engineering-only resource"}
    if resource.endswith(".write") and privilege_level == "operator":
        return {"decision": "BLOCK", "reason": "privilege_escalation: operator requested write action"}

    zone_crossing = zone == "OT" and action == "write"

    if risk_score >= 0.85:
        return {"decision": "BLOCK", "reason": f"risk_score {risk_score} >= 0.85 (critical)"}
    if risk_score >= 0.6:
        return {"decision": "RESTRICT", "reason": f"risk_score {risk_score} in [0.6, 0.85) (high)"}
    if risk_score >= 0.3:
        if zone_crossing:
            return {"decision": "STEP_UP", "reason": f"risk_score {risk_score} + OT write requires step-up auth"}
        return {"decision": "ALLOW", "reason": f"risk_score {risk_score} in [0.3, 0.6), no zone crossing"}
    return {"decision": "ALLOW", "reason": f"risk_score {risk_score} < 0.3 (low)"}
