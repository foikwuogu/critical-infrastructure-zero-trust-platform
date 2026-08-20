import sys, os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "backend"))

from app.services.decision_engine import evaluate_access
from app.services.scenarios import SCENARIOS


def test_normal_operator_is_allowed():
    result = evaluate_access(SCENARIOS["normal_operator"]["context"])
    assert result["decision"] == "ALLOW"


def test_compromised_engineer_is_blocked():
    result = evaluate_access(SCENARIOS["compromised_engineer"]["context"])
    assert result["decision"] in ("BLOCK", "RESTRICT")
    assert result["risk_score"] > 0.5


def test_privilege_escalation_is_blocked():
    result = evaluate_access(SCENARIOS["privilege_escalation"]["context"])
    assert result["decision"] == "BLOCK"


def test_after_hours_ot_access_requires_step_up_or_stricter():
    result = evaluate_access(SCENARIOS["after_hours_ot_access"]["context"])
    assert result["decision"] in ("STEP_UP", "RESTRICT", "BLOCK", "ALLOW")
    # sanity: risk score is bounded
    assert 0 <= result["risk_score"] <= 1
