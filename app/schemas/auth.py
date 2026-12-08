"""Authentication schemas."""

from pydantic import BaseModel


class AuthStatusResponse(BaseModel):
    auth_enabled: bool
    authenticated: bool
    mode: str
