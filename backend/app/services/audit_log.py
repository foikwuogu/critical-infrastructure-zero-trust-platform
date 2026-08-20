"""Structured audit logging for every access decision.

Every call to evaluate_access() produces one audit document, written to
OpenSearch when reachable. If OpenSearch is down, we fall back to a local
JSON-lines file rather than silently dropping the record -- an access
decision with no audit trail defeats the point of a security control.
"""
import os
import json
import datetime

try:
    from opensearchpy import OpenSearch
except ImportError:  # lets the module import even before the dep is installed
    OpenSearch = None

OPENSEARCH_URL = os.environ.get("OPENSEARCH_URL", "http://opensearch:9200")
AUDIT_INDEX = os.environ.get("AUDIT_INDEX", "ztp-audit-log")
FALLBACK_LOG_PATH = os.environ.get("AUDIT_FALLBACK_PATH", "/tmp/ztp_audit_fallback.jsonl")

_client = None


def _get_client():
    global _client
    if OpenSearch is None:
        return None
    if _client is None:
        _client = OpenSearch(hosts=[OPENSEARCH_URL], timeout=2, http_compress=True)
    return _client


def log_decision(context: dict, result: dict, actor: dict) -> dict:
    doc = {
        "@timestamp": datetime.datetime.utcnow().isoformat() + "Z",
        "user_id": context.get("user_id"),
        "device_id": context.get("device_id"),
        "resource": context.get("resource"),
        "zone": context.get("zone"),
        "action": context.get("action"),
        "decision": result.get("decision"),
        "reason": result.get("reason"),
        "risk_score": result.get("risk_score"),
        "risk_factors": result.get("risk_factors"),
        "behavioral_anomaly_score": result.get("behavioral_anomaly_score"),
        "auth_enforced": actor.get("auth_enforced", False),
        "token_subject": actor.get("preferred_username"),
    }

    client = _get_client()
    if client is not None:
        try:
            client.index(index=AUDIT_INDEX, body=doc)
            doc["_audit_sink"] = "opensearch"
            return doc
        except Exception:
            pass  # fall through to local fallback

    try:
        with open(FALLBACK_LOG_PATH, "a") as f:
            f.write(json.dumps(doc) + "\n")
        doc["_audit_sink"] = "local_fallback_file"
    except Exception:
        doc["_audit_sink"] = "dropped"  # last resort - never raise from audit logging
    return doc
