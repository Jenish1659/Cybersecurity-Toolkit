"""Common shared schemas."""

from pydantic import BaseModel


class HealthResponse(BaseModel):
    status: str
    service: str
    version: str
    modules_active: int


class ErrorResponse(BaseModel):
    detail: str
