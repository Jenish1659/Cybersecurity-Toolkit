"""Port Scanner request schema."""

from typing import Union, List
from pydantic import BaseModel, Field


class PortScanRequest(BaseModel):
    target: str
    ports: Union[str, List[int]] = "quick"
    timeout: float = Field(default=0.8, ge=0.1, le=5.0)
