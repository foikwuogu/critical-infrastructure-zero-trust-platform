from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel
from typing import Optional, Dict, Any

from ..services.decision_engine import evaluate_access
from ..services.auth import require_auth
from ..services.ot_client import execute_action

router = APIRouter(prefix="/access", tags=["access"])


class DevicePosture(BaseModel):
    patched: bool = True
    edr_healthy: bool = True
    known_device: bool = True


class Location(BaseModel):
    country: str = "US"
    geo_velocity_kmh: float = 0


class AccessRequest(BaseModel):
    user_id: str
    device_id: str
    device_posture: DevicePosture = DevicePosture()
    resource: str
    zone: str
    action: str
    location: Location = Location()
    time: str
    privilege_level: str = "operator"
    failed_logins_24h: int = 0
    mfa_verified: bool = True


@router.post("/evaluate")
def evaluate(req: AccessRequest, claims: Dict[str, Any] = Depends(require_auth)) -> Dict[str, Any]:
    """Decision only -- no side effects. Use /access/execute to actually
    carry out an authorized action against the target OT/IT service."""
    if claims.get("auth_enforced") and claims.get("preferred_username") != req.user_id:
        raise HTTPException(403, "Token identity does not match requested user_id")
    context = req.model_dump()
    return evaluate_access(context, actor=claims)


@router.post("/execute")
def evaluate_and_execute(req: AccessRequest, claims: Dict[str, Any] = Depends(require_auth)) -> Dict[str, Any]:
    """Evaluates the request and, only if the decision is ALLOW, forwards the
    action to the owning OT/IT service over mTLS. Anything else (STEP_UP,
    RESTRICT, BLOCK) is not executed -- this is the actual enforcement path."""
    if claims.get("auth_enforced") and claims.get("preferred_username") != req.user_id:
        raise HTTPException(403, "Token identity does not match requested user_id")
    context = req.model_dump()
    result = evaluate_access(context, actor=claims)

    if result["decision"] == "ALLOW":
        result["execution"] = execute_action(context["resource"], context["action"])
    else:
        result["execution"] = {"executed": False, "reason": f"not executed - decision was {result['decision']}"}

    return result
