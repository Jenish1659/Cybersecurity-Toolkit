"""Optional API key authentication middleware."""

import os
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.requests import Request
from starlette.responses import JSONResponse


class OptionalAPIKeyMiddleware(BaseHTTPMiddleware):
    """
    Enforces X-API-Key header on /api/* routes only when TOOLKIT_API_KEY is set.
    Leaves /health, /, /static, /docs, /redoc, and /openapi.json accessible.
    """

    async def dispatch(self, request: Request, call_next):
        configured_key = os.getenv("TOOLKIT_API_KEY", "").strip()
        if configured_key and request.url.path.startswith("/api/"):
            provided = request.headers.get("X-API-Key", "")
            if provided != configured_key:
                return JSONResponse(
                    status_code=401,
                    content={"detail": "Invalid or missing API key."},
                )
        return await call_next(request)
