"""Report generation request schema."""

from typing import Dict, Any, Optional
from pydantic import BaseModel


class LiveReportRequest(BaseModel):
    tool_type: str
    target: str
    summary: str
    risk_level: str = "INFO"
    details: Dict[str, Any]
    format: Optional[str] = "html"
