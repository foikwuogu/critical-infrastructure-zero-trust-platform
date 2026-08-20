# Critical Energy Infrastructure Zero-Trust Security Platform

A research prototype and reference security control demonstrating **risk-adaptive Zero
Trust** for IT/OT environments in a simulated critical-energy organization.

> **Status:** research/lab prototype. All OT devices (PLC, SCADA, HMI, historian,
> engineering workstation) are simulated services running in Docker containers.
> Nothing here talks to real field equipment, and it should never be pointed at one
> without a full safety and security review.

---

## 1. Problem

Critical-energy operators increasingly connect OT/ICS assets (PLCs, SCADA, HMIs,
historians) to corporate IT and cloud services. CISA and sector partners have
repeatedly warned that this convergence, combined with legacy "trust the network
perimeter" assumptions, gives attackers a path from a single compromised credential
to direct process-control access and lateral movement across IT/OT.

## 2. Research question

> Can a risk-adaptive Zero Trust architecture reduce unauthorized access and lateral
> movement in a simulated critical-energy OT environment, compared to a traditional
> perimeter/VPN trust model?

## 3. Architecture

```
                 ┌─────────────┐        ┌──────────────┐
 Remote Operator │  Keycloak   │        │   OPA (PDP)  │
 Engineer WS  ───▶  (Identity) │───┐    │ policy-as-   │
 Corporate AD     └─────────────┘   │    │   code       │
                                     ▼    └──────┬───────┘
                          ┌────────────────────┐ │
                          │  FastAPI PEP/PDP   │◀┘
                          │  (this repo)       │
                          │  - Risk Engine     │
                          │  - Anomaly (ML)    │
                          └─────────┬──────────┘
                    ALLOW / STEP-UP / RESTRICT / BLOCK
                                    │
        ┌───────────────┬──────────┼──────────────┬───────────────┐
        ▼               ▼          ▼               ▼               ▼
   SCADA server       HMI     Historian      Engineering WS    Cloud service
   (simulated)     (simulated) (simulated)     (simulated)      (simulated)

  Monitoring: Prometheus + Grafana   |   Logs: OpenSearch (ELK-compatible)
```

Every access request is evaluated as a pipeline (see `docs/architecture.md` for the
full sequence diagram):

```
User → Device → Device posture → Resource sensitivity → IT/OT zone →
Requested action → Time/context → AI anomaly signal → Risk score →
Zero Trust policy (OPA) → ALLOW / STEP_UP / RESTRICT / BLOCK
```

The ML model produces a **signal** (an anomaly score), not the decision. The final
authorization decision is made by a deterministic, explainable policy engine (OPA
rego rules over the computed risk score and context). This is a deliberate design
choice: the system must always be able to justify *why* a request was allowed or
denied, which a black-box classifier alone cannot guarantee.

## 4. Methodology

- **Environment:** Docker Compose simulates a small energy-company IT/OT estate —
  corporate AD, a remote operator, an engineering workstation, a SCADA server, an
  HMI, a historian, and PLC stand-ins — behind a single policy enforcement point
  (the FastAPI service in this repo).
- **Threat scenarios:** five scripted scenarios (see below) exercise compromised
  credentials, untrusted devices, privilege escalation, and off-hours OT access.
- **Access policies:** written as OPA/Rego policy-as-code (`policies/`), versioned
  and testable independent of the Python service.
- **Risk model:** a weighted composite of identity risk, device posture, behavioral
  anomaly, resource sensitivity, geographic anomaly, and privilege level
  (`backend/app/services/risk_engine.py`).
- **Anomaly detection:** unsupervised Isolation Forest over behavioral/login
  features, with Random Forest and Logistic Regression baselines for comparison
  (`backend/app/ml/`).
- **Evaluation metrics:** access-decision accuracy against scenario ground truth,
  false-allow rate on malicious scenarios, precision/recall of the anomaly
  detector, and (qualitatively) reduction in reachable lateral-movement paths
  compared to a flat-network baseline.

## 5. Experiments

| Scenario                  | Traditional (perimeter) model | Zero Trust model (this repo) |
|----------------------------|-------------------------------|-------------------------------|
| Unauthorized OT access     | Allowed                       | Blocked                       |
| Compromised credentials    | Allowed                       | Step-up / Blocked             |
| Untrusted device           | Allowed                       | Blocked                       |
| Lateral movement           | High (flat network)           | Reduced (microsegmented)      |
| Anomaly detection          | Manual                        | Automated (Isolation Forest)  |

Run `make demo` (see below) to execute all five scenarios against both models and
print the comparison table with actual decisions and risk scores.

## Repository layout

```
backend/            FastAPI policy enforcement point + risk engine + ML
  app/main.py        API entrypoint
  app/services/       risk_engine.py, decision_engine.py, opa_client.py
  app/ml/             training + inference for Isolation Forest / RF / LR
  app/simulated_ot/   lightweight stand-ins for PLC/SCADA/HMI/historian/AD
policies/            OPA Rego policy-as-code
ml/                  offline training scripts + synthetic dataset generator
frontend/            React dashboard (scenario buttons, live decision trace)
docs/architecture.md  full sequence diagrams + risk model spec
docker-compose.yml   Postgres, Keycloak, OPA, backend, simulated OT services,
                     Prometheus, Grafana, OpenSearch
```

## Quickstart

```bash
docker compose up --build
# API:        http://localhost:8000/docs
# Grafana:    http://localhost:3000
# OPA:        http://localhost:8181
```

Run the five canned scenarios:

```bash
curl -X POST localhost:8000/simulate/attack -H 'content-type: application/json' \
  -d '{"scenario": "compromised_engineer"}'
```

## Tech stack

FastAPI (Python) · scikit-learn (Isolation Forest / Random Forest / Logistic
Regression) · PostgreSQL · Keycloak · Open Policy Agent · Docker Compose ·
Prometheus + Grafana · OpenSearch · React

## Roadmap / what's stubbed vs. real in this first pass

- ✅ Risk engine, decision pipeline, five scenarios, Isolation Forest training +
  inference, Rego policies, Docker Compose topology — implemented and runnable.
- ✅ Real Keycloak OIDC token verification on `/access/evaluate` (signature,
  issuer, audience, expiry — see "Production auth mode" below), toggled via
  `AUTH_ENFORCE`.
- ✅ Structured audit logging of every decision to OpenSearch, with a
  local-file fallback if OpenSearch is unreachable.
- ✅ Real IT/OT network segmentation in Docker Compose (separate networks;
  only the backend bridges both) and mutual TLS between the backend and every
  simulated OT/IT service — the earlier forgeable header is gone. See
  "Real enforcement path" below.
- ✅ OPA policy unit tests (`policies/access_test.rego`, 8 cases covering
  every decision branch and the hard privilege-escalation rule) gated in CI
  (`.github/workflows/ci.yml`), alongside `opa fmt` formatting checks, backend
  pytest, and a Docker build check on every push/PR.
- ✅ Grafana dashboards are auto-provisioned on startup (datasource +
  dashboard JSON mounted via `grafana/provisioning/`) — no manual panel
  building. Shows total decisions, BLOCK rate, decisions-by-type, decision
  rate over time, and risk-score percentiles, all sourced from the
  `/metrics` endpoint the backend already exports.
- 🚧 The React frontend ships a minimal working dashboard (scenario buttons +
  decision trace); it doesn't yet call `/access/execute` or show authenticated
  per-user requests.

## Real enforcement path: /access/execute

`/access/evaluate` only returns a decision — it has no side effects. The
control actually *enforcing* anything is `/access/execute`: it evaluates the
request and, only when the decision is `ALLOW`, forwards the action to the
owning OT/IT service over **mutual TLS**. The client certificate the backend
presents (`certs/backend-client.crt/key`, generated by
`certs/generate_certs.sh`) is what OT-facing services actually trust — they
require a valid client cert at the TLS handshake before your request ever
reaches application code, so this can't be bypassed by spoofing a header the
way the earlier prototype could.

```bash
curl -s -X POST http://localhost:8000/access/execute \
  -H "content-type: application/json" \
  -d '{"user_id":"eng_jsmith","device_id":"eng-ws-08","resource":"historian.read","zone":"OT","action":"read","time":"2026-08-19T14:00:00Z","privilege_level":"engineer"}'
```

A `BLOCK`/`RESTRICT`/`STEP_UP` decision is reported with `"execution": {"executed": false, ...}` and nothing is forwarded to the OT service — you can verify this directly by checking `scada_server`'s logs stay silent on a blocked request.

### Network segmentation

`docker-compose.yml` now puts IT-side services (Keycloak, Postgres, OPA,
observability stack, corporate AD/cloud) on one Docker network and OT-side
services (SCADA, HMI, historian, PLC, engineering workstation) on a
*separate* network. **The backend is the only service attached to both** —
it is the policy enforcement point bridging IT and OT, matching the
architecture diagram, rather than a flat network where everything can reach
everything.

### Generating the mTLS certs

```bash
bash certs/generate_certs.sh
```

This creates a lab CA plus a server cert (used by all simulated OT/IT
services) and a client cert (used only by the backend). **These are lab-only
keys for this reference architecture — do not reuse them, and do not commit
`*.key` files, for anything touching real infrastructure.** A real deployment
issues certs from your organization's actual PKI, ideally with per-service
identities rather than one shared server cert.



By default (`AUTH_ENFORCE=false` in `docker-compose.yml`) `/access/evaluate`
accepts requests without a token, which is what the demo scenarios and
dashboard use. To exercise real Keycloak-verified access control:

1. Set `AUTH_ENFORCE: "true"` for the `backend` service in `docker-compose.yml`
   and restart it.
2. Get a token for one of the demo users (realm/client are auto-imported from
   `keycloak/realm-export.json` — **change these demo credentials before any
   real deployment**):

   ```bash
   curl -s -X POST \
     http://localhost:8080/realms/ztp/protocol/openid-connect/token \
     -d client_id=ztp-backend \
     -d client_secret=ztp-backend-dev-secret \
     -d grant_type=password \
     -d username=eng_jsmith \
     -d password=demo-password | python3 -c "import sys,json; print(json.load(sys.stdin)['access_token'])"
   ```

3. Call the real endpoint with it — `user_id` in the body must match the
   token's username, or you get a 403:

   ```bash
   TOKEN="<paste from step 2>"
   curl -s -X POST http://localhost:8000/access/evaluate \
     -H "Authorization: Bearer $TOKEN" \
     -H "content-type: application/json" \
     -d '{"user_id":"eng_jsmith","device_id":"eng-ws-08","resource":"historian.read","zone":"OT","action":"read","time":"2026-08-19T14:00:00Z","privilege_level":"engineer"}'
   ```

Every call to `/access/evaluate` or `/simulate/attack` writes a structured
audit document to OpenSearch (index `ztp-audit-log`), falling back to
`/tmp/ztp_audit_fallback.jsonl` inside the backend container if OpenSearch is
unreachable. Query recent decisions:

```bash
curl -s http://localhost:9200/ztp-audit-log/_search?pretty
```

## Dashboards & CI

Grafana at `http://localhost:3000` (admin/admin) comes pre-loaded with a
"Zero Trust Platform" folder containing the access-decision dashboard — no
manual setup. It reads directly from `/metrics` via Prometheus.

`opa test policies/ -v` runs the policy unit tests locally; the same command
runs in CI (`.github/workflows/ci.yml`) on every push/PR, alongside backend
pytest and a Docker build check, so a bad policy or code change is caught
before merge rather than in production.

## Citation

If this is used alongside "NLP-Driven Zero Trust: Automating Security Policy
Generation and Access Review," cite both the paper and this repository.
