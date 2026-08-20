"""mTLS client for the PEP to call simulated OT/IT services.

The client certificate here is the trust anchor for OT-facing services -- they
require CERT_REQUIRED at the TLS layer, so a connection cannot even complete a
handshake without possessing backend-client.key. This replaces the earlier
X-ZT-Decision header, which was just an app-layer hint any network-adjacent
caller could forge; only the PEP holds this key.
"""
import os
import httpx

CERTS_DIR = os.environ.get("CERTS_DIR", "/certs")
CLIENT_CERT = os.path.join(CERTS_DIR, "backend-client.crt")
CLIENT_KEY = os.path.join(CERTS_DIR, "backend-client.key")
CA_CERT = os.path.join(CERTS_DIR, "ca.crt")

RESOURCE_SERVICE_MAP = {
    "scada.setpoint.read": "https://scada_server:8443",
    "scada.setpoint.write": "https://scada_server:8443",
    "hmi.view": "https://hmi:8443",
    "hmi.control": "https://hmi:8443",
    "historian.read": "https://historian:8443",
    "engineering_ws.programming": "https://engineering_workstation:8443",
    "corporate.email": "https://corporate_ad:8443",
    "cloud.reporting": "https://cloud_service:8443",
}


def _client() -> httpx.Client:
    return httpx.Client(cert=(CLIENT_CERT, CLIENT_KEY), verify=CA_CERT, timeout=3.0)


def execute_action(resource: str, action: str) -> dict:
    """Forward an already-authorized action to the owning OT/IT service over
    mTLS. Only ever called after the policy engine has returned ALLOW --
    this function performs no authorization itself."""
    base_url = RESOURCE_SERVICE_MAP.get(resource)
    if base_url is None:
        return {"executed": False, "reason": f"no service mapped for resource '{resource}'"}
    try:
        with _client() as client:
            resp = client.post(f"{base_url}/action", params={"action": action})
            resp.raise_for_status()
            return {"executed": True, "service_response": resp.json()}
    except Exception as exc:
        return {"executed": False, "reason": f"OT service call failed: {exc}"}
