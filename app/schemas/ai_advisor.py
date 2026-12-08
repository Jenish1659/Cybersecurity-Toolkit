"""AI Advisor request schema."""

from typing import Optional, Dict, Any
from pydantic import BaseModel, Field


class CustomAnalysisRequest(BaseModel):
    module_type: str = Field(..., description="Target module (port_scanner, log_analyzer, header_checker, password_checker, file_hasher)")
    finding_summary: str
    raw_data: Optional[Dict[str, Any]] = None
    api_key: Optional[str] = None
