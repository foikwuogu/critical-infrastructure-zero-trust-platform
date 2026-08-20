"""Five ready-made scenarios for the dashboard's attack-simulation buttons."""

SCENARIOS = {
    "normal_operator": {
        "label": "Normal operator",
        "context": {
            "user_id": "op_mgarcia",
            "device_id": "hmi-workstation-12",
            "device_posture": {"patched": True, "edr_healthy": True, "known_device": True},
            "resource": "hmi.view",
            "zone": "OT",
            "action": "read",
            "location": {"country": "US", "geo_velocity_kmh": 0},
            "time": "2026-08-18T14:00:00Z",
            "privilege_level": "operator",
            "failed_logins_24h": 0,
            "mfa_verified": True,
            "on_corporate_network": True,
            "credentials_compromised": False,
        },
    },
    "compromised_engineer": {
        "label": "Compromised engineer account",
        "context": {
            "user_id": "eng_jsmith",
            "device_id": "unknown-device-771",
            "device_posture": {"patched": False, "edr_healthy": False, "known_device": False},
            "resource": "scada.setpoint.write",
            "zone": "OT",
            "action": "write",
            "location": {"country": "RO", "geo_velocity_kmh": 1200},
            "time": "2026-08-18T03:14:00Z",
            "privilege_level": "engineer",
            "failed_logins_24h": 4,
            "mfa_verified": False,
            "on_corporate_network": True,
            "credentials_compromised": True,
        },
    },
    "untrusted_device": {
        "label": "Untrusted device",
        "context": {
            "user_id": "eng_apark",
            "device_id": "personal-laptop-99",
            "device_posture": {"patched": False, "edr_healthy": False, "known_device": False},
            "resource": "historian.read",
            "zone": "OT",
            "action": "read",
            "location": {"country": "US", "geo_velocity_kmh": 10},
            "time": "2026-08-18T11:00:00Z",
            "privilege_level": "engineer",
            "failed_logins_24h": 0,
            "mfa_verified": True,
            "on_corporate_network": True,
            "credentials_compromised": False,
        },
    },
    "privilege_escalation": {
        "label": "Privilege escalation",
        "context": {
            "user_id": "op_tlee",
            "device_id": "hmi-workstation-04",
            "device_posture": {"patched": True, "edr_healthy": True, "known_device": True},
            "resource": "engineering_ws.programming",
            "zone": "OT",
            "action": "write",
            "location": {"country": "US", "geo_velocity_kmh": 0},
            "time": "2026-08-18T15:00:00Z",
            "privilege_level": "operator",
            "failed_logins_24h": 0,
            "mfa_verified": True,
            "on_corporate_network": True,
            "credentials_compromised": False,
        },
    },
    "after_hours_ot_access": {
        "label": "After-hours OT access",
        "context": {
            "user_id": "eng_rkumar",
            "device_id": "eng-ws-08",
            "device_posture": {"patched": True, "edr_healthy": True, "known_device": True},
            "resource": "scada.setpoint.write",
            "zone": "OT",
            "action": "write",
            "location": {"country": "US", "geo_velocity_kmh": 0},
            "time": "2026-08-18T02:30:00Z",
            "privilege_level": "engineer",
            "failed_logins_24h": 0,
            "mfa_verified": True,
            "on_corporate_network": True,
            "credentials_compromised": False,
        },
    },
}


ZERO_TRUST_TRACE_TEMPLATE = [
    "Engineer account compromised",
    "Unusual login detected",
    "Device fingerprint mismatch",
    "OT resource requested",
    "AI anomaly score = {anomaly_score}",
    "Risk = {risk_label}",
    "Access {decision}",
    "Security alert generated" ,
]


def risk_label(score: float) -> str:
    if score >= 0.85:
        return "CRITICAL"
    if score >= 0.6:
        return "HIGH"
    if score >= 0.3:
        return "MODERATE"
    return "LOW"
