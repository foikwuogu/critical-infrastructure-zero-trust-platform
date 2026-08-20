# Architecture & Risk Model

## Decision pipeline

Every request hits the FastAPI Policy Enforcement Point (`POST /access/evaluate`)
with a context payload:

```json
{
  "user_id": "eng_jsmith",
  "device_id": "laptop-4821",
  "device_posture": {"patched": true, "edr_healthy": true, "known_device": true},
  "resource": "scada.setpoint.write",
  "zone": "OT",
  "action": "write",
  "location": {"country": "US", "geo_velocity_kmh": 0},
  "time": "2026-08-18T14:00:00Z",
  "privilege_level": "engineer"
}
```

Pipeline stages (`backend/app/services/decision_engine.py`):

1. **Identity resolution** — look up user + recent auth events (simulated Keycloak
   session claims).
2. **Device posture check** — patched? EDR healthy? device previously enrolled?
3. **Resource sensitivity lookup** — static table mapping resource → sensitivity
   tier (`policies/resources.rego`).
4. **Zone check** — is this an IT→OT boundary crossing? (microsegmentation rule)
5. **Behavioral/anomaly signal** — Isolation Forest score over
   `[hour_of_day, geo_velocity, resource_sensitivity, is_new_device, privilege_level,
   failed_logins_24h]`.
6. **Risk score** — weighted composite (see below).
7. **Policy decision (OPA)** — Rego rules map `(risk_score, zone, resource,
   posture)` → `ALLOW | STEP_UP | RESTRICT | BLOCK`, with a human-readable reason.
8. **Response + audit log** — decision, contributing factors, and reason are
   returned to the caller and written to the audit log (OpenSearch-compatible JSON
   lines).

## Risk score formula

```
risk = 0.20 * identity_risk
     + 0.20 * device_risk
     + 0.25 * behavioral_anomaly      # Isolation Forest output, normalized 0-1
     + 0.15 * resource_sensitivity
     + 0.10 * geographic_anomaly
     + 0.10 * privilege_level_weight
```

Weights are configurable in `backend/app/services/risk_engine.py::RISK_WEIGHTS` and
should be treated as a starting point for experimentation, not a validated
production tuning.

## Decision thresholds (`policies/access.rego`)

| risk_score      | Additional condition                  | Decision  |
|------------------|----------------------------------------|-----------|
| < 0.3            | —                                       | ALLOW     |
| 0.3 – 0.6        | resource in OT and zone crossing        | STEP_UP   |
| 0.3 – 0.6        | otherwise                               | ALLOW     |
| 0.6 – 0.85       | —                                        | RESTRICT  |
| ≥ 0.85           | —                                        | BLOCK     |

RESTRICT means read-only / no write to OT setpoints even if authenticated.

## The five scenarios

1. **normal_operator** — known device, business hours, low privilege resource →
   expect ALLOW.
2. **compromised_engineer** — engineer credentials, new/unrecognized device,
   impossible-travel geo velocity, requesting SCADA setpoint write → expect
   anomaly score ≈0.9+, risk CRITICAL, decision BLOCK, alert generated.
3. **untrusted_device** — valid user, device fails posture check (EDR unhealthy /
   unpatched) → expect BLOCK or STEP_UP depending on resource sensitivity.
4. **privilege_escalation** — operator-level identity attempting an
   engineer/admin-only action → expect BLOCK regardless of risk score
   (hard policy rule, not just risk-based).
5. **after_hours_ot_access** — otherwise-normal request outside configured
   maintenance windows for OT write actions → expect STEP_UP.

Each scenario also runs a **traditional-model shadow evaluation**
(`backend/app/services/traditional_model.py`) that simply checks "is this user on
the corporate VPN/network," to produce the comparison table in the README.

## Attack-path comparison (what the "no Zero Trust" trace shows)

```
Compromised account
      ↓
Corporate network access      (perimeter trust: ALLOWED)
      ↓
OT network access             (flat network: ALLOWED)
      ↓
SCADA access                  (no segmentation: ALLOWED)
      ↓
Lateral movement              (no continuous verification: ALLOWED)
```

vs. the Zero Trust trace:

```
Engineer account compromised
      ↓
Unusual login detected           (behavioral anomaly)
      ↓
Device fingerprint mismatch      (device posture fails)
      ↓
OT resource requested            (zone/microsegmentation check)
      ↓
AI anomaly score = 0.94
      ↓
Risk = CRITICAL
      ↓
Access DENIED
      ↓
Security alert generated
```

Both traces are produced by `GET /simulate/attack/{scenario}` and rendered
side-by-side in the React dashboard.
