from fastapi import APIRouter, HTTPException
from pydantic import BaseModel

from ..services.decision_engine import evaluate_access
from ..services.traditional_model import evaluate_traditional
from ..services.scenarios import SCENARIOS, risk_label

router = APIRouter(prefix="/simulate", tags=["simulate"])


class ScenarioRequest(BaseModel):
    scenario: str


@router.get("/scenarios")
def list_scenarios():
    return {key: val["label"] for key, val in SCENARIOS.items()}


@router.post("/attack")
def run_scenario(req: ScenarioRequest):
    if req.scenario not in SCENARIOS:
        raise HTTPException(404, f"Unknown scenario '{req.scenario}'. See GET /simulate/scenarios")

    context = SCENARIOS[req.scenario]["context"]

    zt_result = evaluate_access(context)
    traditional_result = evaluate_traditional(context)

    zt_trace = [
        f"User {context['user_id']} requests {context['resource']} ({context['action']})",
        f"Device posture check: {context['device_posture']}",
        f"Zone: {context['zone']}",
        f"AI anomaly score = {zt_result['behavioral_anomaly_score']}",
        f"Risk = {risk_label(zt_result['risk_score'])} ({zt_result['risk_score']})",
        f"Access {zt_result['decision']}",
    ]
    if zt_result["decision"] in ("BLOCK", "RESTRICT", "STEP_UP"):
        zt_trace.append("Security alert generated")

    return {
        "scenario": req.scenario,
        "label": SCENARIOS[req.scenario]["label"],
        "zero_trust": {**zt_result, "trace": zt_trace},
        "traditional_model": traditional_result,
    }


@router.get("/attack/all")
def run_all_scenarios():
    results = []
    for key in SCENARIOS:
        results.append(run_scenario(ScenarioRequest(scenario=key)))
    return results
