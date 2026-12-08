"""Authentication status and verification endpoints."""

import os
from fastapi import APIRouter, Request
from app.schemas.auth import AuthStatusResponse

router = APIRouter(prefix="/api/auth", tags=["Authentication"])


@router.get("/status", response_model=AuthStatusResponse)
async def get_auth_status(request: Request):
    """Reports whether API key authentication is enabled and if the caller is authenticated."""
    configured_key = os.getenv("TOOLKIT_API_KEY", "").strip()
    if not configured_key:
        return AuthStatusResponse(auth_enabled=False, authenticated=True, mode="open")

    provided = request.headers.get("X-API-Key", "")
    return AuthStatusResponse(
        auth_enabled=True,
        authenticated=(provided == configured_key),
        mode="api_key",
    )
