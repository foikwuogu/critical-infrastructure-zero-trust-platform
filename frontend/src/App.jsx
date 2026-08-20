import React, { useState } from "react";

const API_BASE = import.meta.env.VITE_API_BASE || "http://localhost:8000";

const SCENARIOS = [
  { key: "normal_operator", label: "Normal Operator" },
  { key: "compromised_engineer", label: "Compromised Engineer Account" },
  { key: "untrusted_device", label: "Untrusted Device" },
  { key: "privilege_escalation", label: "Privilege Escalation" },
  { key: "after_hours_ot_access", label: "After-Hours OT Access" },
];

const decisionColor = {
  ALLOW: "#3fb950",
  STEP_UP: "#d29922",
  RESTRICT: "#db6d28",
  BLOCK: "#f85149",
};

function Badge({ decision }) {
  return (
    <span
      style={{
        background: decisionColor[decision] || "#555",
        color: "#111",
        padding: "2px 10px",
        borderRadius: 12,
        fontWeight: 700,
        fontSize: 13,
      }}
    >
      {decision}
    </span>
  );
}

export default function App() {
  const [result, setResult] = useState(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState(null);

  async function runScenario(key) {
    setLoading(true);
    setError(null);
    try {
      const resp = await fetch(`${API_BASE}/simulate/attack`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ scenario: key }),
      });
      if (!resp.ok) throw new Error(`API error ${resp.status}`);
      setResult(await resp.json());
    } catch (e) {
      setError(e.message);
    } finally {
      setLoading(false);
    }
  }

  return (
    <div style={{ maxWidth: 980, margin: "0 auto", padding: 24 }}>
      <h1 style={{ marginBottom: 4 }}>Critical Energy Zero-Trust Platform</h1>
      <p style={{ color: "#9aa4af", marginTop: 0 }}>
        Attack simulation — Zero Trust vs. traditional perimeter model
      </p>

      <div style={{ display: "flex", flexWrap: "wrap", gap: 10, margin: "20px 0" }}>
        {SCENARIOS.map((s) => (
          <button
            key={s.key}
            onClick={() => runScenario(s.key)}
            style={{
              padding: "10px 16px",
              borderRadius: 8,
              border: "1px solid #30363d",
              background: "#161b22",
              color: "#e6e6e6",
              cursor: "pointer",
              fontSize: 14,
            }}
          >
            {s.label}
          </button>
        ))}
      </div>

      {loading && <p>Running scenario…</p>}
      {error && <p style={{ color: "#f85149" }}>{error}</p>}

      {result && (
        <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: 20 }}>
          <Panel title="Zero Trust (this platform)">
            <p>
              Decision: <Badge decision={result.zero_trust.decision} /> — risk score{" "}
              <strong>{result.zero_trust.risk_score}</strong>
            </p>
            <p style={{ color: "#9aa4af" }}>{result.zero_trust.reason}</p>
            <Trace steps={result.zero_trust.trace} />
          </Panel>

          <Panel title="Traditional (perimeter trust)">
            <p>
              Decision: <Badge decision={result.traditional_model.decision} />
            </p>
            <Trace steps={result.traditional_model.trace} />
          </Panel>
        </div>
      )}
    </div>
  );
}

function Panel({ title, children }) {
  return (
    <div style={{ border: "1px solid #30363d", borderRadius: 10, padding: 16, background: "#0d1117" }}>
      <h3 style={{ marginTop: 0 }}>{title}</h3>
      {children}
    </div>
  );
}

function Trace({ steps }) {
  return (
    <ol style={{ paddingLeft: 18, lineHeight: 1.8 }}>
      {steps.map((s, i) => (
        <li key={i} style={{ color: "#c9d1d9" }}>
          {s}
        </li>
      ))}
    </ol>
  );
}
