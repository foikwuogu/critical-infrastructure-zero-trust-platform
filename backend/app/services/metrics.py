from prometheus_client import Counter, Histogram, generate_latest, CONTENT_TYPE_LATEST

ACCESS_DECISIONS = Counter(
    "ztp_access_decisions_total",
    "Count of access decisions made by the Zero Trust PEP",
    ["decision"],
)

RISK_SCORE = Histogram(
    "ztp_risk_score",
    "Distribution of computed risk scores",
    buckets=[0.1, 0.2, 0.3, 0.4, 0.5, 0.6, 0.7, 0.8, 0.9, 1.0],
)


def record_decision(decision: str, risk_score: float):
    ACCESS_DECISIONS.labels(decision=decision).inc()
    RISK_SCORE.observe(risk_score)


def metrics_response():
    return generate_latest(), CONTENT_TYPE_LATEST
