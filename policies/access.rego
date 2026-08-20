package ztp.access

import future.keywords.if

default decision := "ALLOW"

# Hard rule: privilege escalation is always blocked, regardless of risk score.
is_privilege_escalation if {
	input.privilege_level == "operator"
	startswith(input.resource, "engineering_ws")
}

is_privilege_escalation if {
	input.privilege_level == "operator"
	endswith(input.resource, ".write")
}

zone_crossing if {
	input.zone == "OT"
	input.action == "write"
}

decision := {"decision": "BLOCK", "reason": "privilege_escalation"} if {
	is_privilege_escalation
} else := {"decision": "BLOCK", "reason": sprintf("risk_score %v >= 0.85 (critical)", [input.risk_score])} if {
	input.risk_score >= 0.85
} else := {"decision": "RESTRICT", "reason": sprintf("risk_score %v in [0.6, 0.85)", [input.risk_score])} if {
	input.risk_score >= 0.6
} else := {"decision": "STEP_UP", "reason": "risk in [0.3,0.6) with OT write zone crossing"} if {
	input.risk_score >= 0.3
	zone_crossing
} else := {"decision": "ALLOW", "reason": sprintf("risk_score %v below step-up/block thresholds", [input.risk_score])}
