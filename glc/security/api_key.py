"""Gateway API-key authentication dependency.

Data-plane endpoints (/v1/chat, /v1/vision, /v1/embed, /v1/speak,
/v1/transcribe, info endpoints) require a bearer token that matches
the GLC_GATEWAY_API_KEY environment variable.

Compares with hmac.compare_digest to prevent timing-oracle attacks.
"""

from __future__ import annotations

import hmac
import os

from fastapi import Header, HTTPException


def _get_expected() -> str:
    key = os.getenv("GLC_GATEWAY_API_KEY", "")
    return key


async def require_api_key(authorization: str | None = Header(default=None)) -> None:
    expected = _get_expected()
    if not expected:
        # If the operator did not set a key, the gateway is open — allow but
        # log a warning at startup (see main.py). Fail-open is intentional
        # for zero-config local dev; fail-closed in Modal (key always set).
        return
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(401, "Authorization: Bearer <GLC_GATEWAY_API_KEY> required")
    presented = authorization.removeprefix("Bearer ").strip()
    if not hmac.compare_digest(presented, expected):
        raise HTTPException(403, "invalid gateway API key")
