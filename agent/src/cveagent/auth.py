"""Bearer-token auth for the agent API. The token is logged at startup."""
import logging
import os
import secrets

from fastapi import Header, HTTPException

log = logging.getLogger("cveagent.auth")

_token: str | None = None


def init_token() -> str:
    global _token
    _token = os.environ.get("AGENT_BEARER_TOKEN") or secrets.token_urlsafe(32)
    log.info("agent bearer token (send as 'Authorization: Bearer <token>'): %s", _token)
    return _token


def get_token() -> str:
    return _token if _token is not None else init_token()


async def require_bearer(authorization: str = Header(default="")) -> None:
    if not secrets.compare_digest(authorization, f"Bearer {get_token()}"):
        raise HTTPException(status_code=401, detail="invalid or missing bearer token")
