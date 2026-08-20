package ztp.access

import future.keywords.if

# --- ALLOW cases -----------------------------------------------------------

test_low_risk_read_is_allowed if {
	decision.decision == "ALLOW" with input as {
		"risk_score": 0.1,
		"zone": "OT",
		"resource": "historian.read",
		"action": "read",
		"privilege_level": "engineer",
	}
}

test_moderate_risk_no_zone_crossing_is_allowed if {
	decision.decision == "ALLOW" with input as {
		"risk_score": 0.45,
		"zone": "IT",
		"resource": "corporate.email",
		"action": "read",
		"privilege_level": "operator",
	}
}

# --- STEP_UP cases -----------------------------------------------------------

test_moderate_risk_ot_write_requires_step_up if {
	decision.decision == "STEP_UP" with input as {
		"risk_score": 0.45,
		"zone": "OT",
		"resource": "scada.setpoint.write",
		"action": "write",
		"privilege_level": "engineer",
	}
}

# --- RESTRICT cases -----------------------------------------------------------

test_high_risk_is_restricted if {
	decision.decision == "RESTRICT" with input as {
		"risk_score": 0.7,
		"zone": "OT",
		"resource": "hmi.control",
		"action": "write",
		"privilege_level": "engineer",
	}
}

# --- BLOCK cases -----------------------------------------------------------

test_critical_risk_is_blocked if {
	decision.decision == "BLOCK" with input as {
		"risk_score": 0.9,
		"zone": "OT",
		"resource": "scada.setpoint.write",
		"action": "write",
		"privilege_level": "engineer",
	}
}

test_operator_engineering_ws_is_blocked_regardless_of_risk if {
	decision.decision == "BLOCK" with input as {
		"risk_score": 0.05,
		"zone": "OT",
		"resource": "engineering_ws.programming",
		"action": "write",
		"privilege_level": "operator",
	}
}

test_operator_write_action_is_blocked_regardless_of_risk if {
	decision.decision == "BLOCK" with input as {
		"risk_score": 0.05,
		"zone": "OT",
		"resource": "scada.setpoint.write",
		"action": "write",
		"privilege_level": "operator",
	}
}

test_engineer_write_at_low_risk_is_not_blocked_by_privilege_rule if {
	decision.decision != "BLOCK" with input as {
		"risk_score": 0.05,
		"zone": "IT",
		"resource": "scada.setpoint.write",
		"action": "write",
		"privilege_level": "engineer",
	}
}
