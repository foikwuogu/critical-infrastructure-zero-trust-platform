from . import risk_engine, opa_client, metrics, audit_log
from ..ml.anomaly import scorer, features_from_context


def evaluate_access(context: dict, actor: dict = None) -> dict:
    actor = actor or {}
    features = features_from_context(context)
    anomaly_score = scorer.score(features)

    factors = risk_engine.compute_risk(context, anomaly_score)
    risk_score = factors.score()

    policy_result = opa_client.evaluate_policy(risk_score, context, factors.detail)
    metrics.record_decision(policy_result["decision"], risk_score)

    result = {
        "decision": policy_result["decision"],
        "reason": policy_result["reason"],
        "risk_score": risk_score,
        "risk_factors": factors.detail,
        "behavioral_anomaly_score": round(anomaly_score, 4),
        "pipeline": [
            "user", "device", "device_posture", "resource_sensitivity",
            "it_ot_zone", "requested_action", "time_context",
            "ai_anomaly_signal", "risk_score", "zero_trust_policy", "decision",
        ],
    }
    audit_log.log_decision(context, result, actor)
    return result
