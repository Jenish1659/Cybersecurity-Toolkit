"""HTTP Security Headers request schema."""

from pydantic import BaseModel


class HeaderScanRequest(BaseModel):
    url: str
