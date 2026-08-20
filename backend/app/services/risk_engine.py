"""Weighted composite risk scoring.

The ML anomaly model (see app/ml/anomaly.py) contributes ONE signal
(`behavioral_anomaly`) into this formula. The risk engine — not the model — is
what a human can audit and explain.
"""
from dataclasses import dataclass, field
from typing import Dict


RISK_WEIGHTS: Dict[str, float] = {
    "identity_risk": 0.20,
    "device_risk": 0.20,
    "behavioral_anomaly": 0.25,
    "resource_sensitivity": 0.15,
    "geographic_anomaly": 0.10,
    "privilege_level_weight": 0.10,
}

PRIVILEGE_WEIGHTS = {
    "operator": 0.3,
    "engineer": 0.6,
    "admin": 1.0,
}

RESOURCE_SENSITIVITY = {
    "historian.read": 0.2,
    "hmi.view": 0.3,
    "hmi.control": 0.6,
    "scada.setpoint.read": 0.5,
    "scada.setpoint.write": 0.95,
    "engineering_ws.programming": 0.9,
    "corporate.email": 0.1,
    "cloud.reporting": 0.2,
}


@dataclass
class RiskFactors:
    identity_risk: float
    device_risk: float
    behavioral_anomaly: float
    resource_sensitivity: float
    geographic_anomaly: float
    privilege_level_weight: float
    detail: Dict[str, float] = field(default_factory=dict)

    def score(self) -> float:
        total = 0.0
        for factor, weight in RISK_WEIGHTS.items():
            value = getattr(self, factor)
            total += weight * value
            self.detail[factor] = round(value, 4)
        return round(min(total, 1.0), 4)


def identity_risk(failed_logins_24h: int, mfa_verified: bool) -> float:
    base = min(failed_logins_24h / 5.0, 1.0)
    if not mfa_verified:
        base = min(base + 0.4, 1.0)
    return round(base, 4)


def device_risk(posture: dict) -> float:
    penalties = 0.0
    if not posture.get("patched", False):
        penalties += 0.4
    if not posture.get("edr_healthy", False):
        penalties += 0.4
    if not posture.get("known_device", False):
        penalties += 0.3
    return round(min(penalties, 1.0), 4)


def resource_sensitivity(resource: str) -> float:
    return RESOURCE_SENSITIVITY.get(resource, 0.5)


def geographic_anomaly(geo_velocity_kmh: float) -> float:
    # "Impossible travel" heuristic: >900 km/h implies a location jump no
    # normal travel explains.
    if geo_velocity_kmh <= 0:
        return 0.0
    return round(min(geo_velocity_kmh / 900.0, 1.0), 4)


def privilege_level_weight(privilege_level: str) -> float:
    return PRIVILEGE_WEIGHTS.get(privilege_level, 0.5)


def compute_risk(context: dict, behavioral_anomaly_score: float) -> RiskFactors:
    """context: the raw request payload from /access/evaluate."""
    posture = context.get("device_posture", {})
    location = context.get("location", {})

    factors = RiskFactors(
        identity_risk=identity_risk(
            failed_logins_24h=context.get("failed_logins_24h", 0),
            mfa_verified=context.get("mfa_verified", True),
        ),
        device_risk=device_risk(posture),
        behavioral_anomaly=round(float(behavioral_anomaly_score), 4),
        resource_sensitivity=resource_sensitivity(context.get("resource", "")),
        geographic_anomaly=geographic_anomaly(location.get("geo_velocity_kmh", 0)),
        privilege_level_weight=privilege_level_weight(
            context.get("privilege_level", "operator")
        ),
    )
    return factors
