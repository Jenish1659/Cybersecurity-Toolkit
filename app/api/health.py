"""System health check endpoints."""

from fastapi import APIRouter
from app.core.constants import APP_NAME, APP_VERSION
from app.schemas.common import HealthResponse

router = APIRouter(tags=["System"])


@router.get("/health", response_model=HealthResponse)
async def health_check():
    """Returns service health status and active module count."""
    return HealthResponse(
        status="healthy",
        service=APP_NAME,
        version=APP_VERSION,
        modules_active=6,
    )
