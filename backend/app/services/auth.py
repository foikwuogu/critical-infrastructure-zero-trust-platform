"""JWT verification against Keycloak's JWKS endpoint.

In production, every call to POST /access/evaluate must present a valid Bearer
token issued by Keycloak. We verify the token's signature, issuer, audience,
and expiry against Keycloak's published keys -- we do NOT trust the caller's
claimed identity in the request body. `user_id` in the request must match the
token's `preferred_username`, or the request is rejected.

Set AUTH_ENFORCE=false only for local demo/dev use (e.g. driving the
/simulate/attack scenarios without standing up Keycloak).
"""
import os
import time
from typing import Optional

import httpx
from fastapi import Header, HTTPException
from jose import jwt
from jose.exceptions import JWTError

KEYCLOAK_ISSUER = os.environ.get("KEYCLOAK_ISSUER", "http://keycloak:8080/realms/ztp")
KEYCLOAK_AUDIENCE = os.environ.get("KEYCLOAK_AUDIENCE", "ztp-backend")
AUTH_ENFORCE = os.environ.get("AUTH_ENFORCE", "true").lower() == "true"

_jwks_cache = {"keys": None, "fetched_at": 0.0}
_JWKS_TTL_SECONDS = 300


def _fetch_jwks() -> dict:
    with httpx.Client(timeout=3.0) as client:
        resp = client.get(f"{KEYCLOAK_ISSUER}/protocol/openid-connect/certs")
        resp.raise_for_status()
        return resp.json()


def _get_jwks(force_refresh: bool = False) -> dict:
    now = time.time()
    if (
        not force_refresh
        and _jwks_cache["keys"] is not None
        and now - _jwks_cache["fetched_at"] < _JWKS_TTL_SECONDS
    ):
        return _jwks_cache["keys"]
    try:
        jwks = _fetch_jwks()
    except Exception as exc:
        raise HTTPException(503, f"Cannot reach identity provider to verify token: {exc}")
    _jwks_cache["keys"] = jwks
    _jwks_cache["fetched_at"] = now
    return jwks


def verify_token(token: str) -> dict:
    try:
        header = jwt.get_unverified_header(token)
    except JWTError:
        raise HTTPException(401, "Malformed token")

    jwks = _get_jwks()
    key = next((k for k in jwks.get("keys", []) if k.get("kid") == header.get("kid")), None)
    if key is None:
        # Key may have rotated since our cache was populated - refresh once.
        jwks = _get_jwks(force_refresh=True)
        key = next((k for k in jwks.get("keys", []) if k.get("kid") == header.get("kid")), None)
        if key is None:
            raise HTTPException(401, "Unknown signing key")

    try:
        claims = jwt.decode(
            token,
            key,
            algorithms=[header.get("alg", "RS256")],
            audience=KEYCLOAK_AUDIENCE,
            issuer=KEYCLOAK_ISSUER,
        )
    except JWTError as exc:
        raise HTTPException(401, f"Invalid token: {exc}")

    return claims


def require_auth(authorization: Optional[str] = Header(default=None)) -> dict:
    """FastAPI dependency: returns verified token claims. In demo mode
    (AUTH_ENFORCE=false) it returns a clearly-marked bypass identity instead,
    so callers can tell from the response whether auth was actually checked."""
    if not AUTH_ENFORCE:
        return {"preferred_username": "dev-mode-bypass", "auth_enforced": False}

    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(401, "Missing bearer token")

    token = authorization[len("Bearer "):]
    claims = verify_token(token)
    claims["auth_enforced"] = True
    return claims
