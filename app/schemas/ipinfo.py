"""IP Intelligence request schema."""

from pydantic import BaseModel


class IPInfoRequest(BaseModel):
    target: str
