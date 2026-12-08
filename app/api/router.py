"""Central API router aggregating all toolkit endpoints."""

from fastapi import APIRouter
from app.api import (
    health,
    auth,
    ports,
    hasher,
    password,
    ipinfo,
    headers,
    logs,
    ai_advisor,
    history,
    reports,
)

api_router = APIRouter()

api_router.include_router(health.router)
api_router.include_router(auth.router)
api_router.include_router(ports.router)
api_router.include_router(hasher.router)
api_router.include_router(password.router)
api_router.include_router(ipinfo.router)
api_router.include_router(headers.router)
api_router.include_router(logs.router)
api_router.include_router(ai_advisor.router)
api_router.include_router(history.router)
api_router.include_router(reports.router)
