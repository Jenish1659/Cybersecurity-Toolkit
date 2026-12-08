"""Password Auditor request schema."""

from pydantic import BaseModel


class PasswordAuditRequest(BaseModel):
    password: str
