"""Scan History schemas."""

from typing import Optional, Dict, Any
from pydantic import BaseModel


class HistoryRecordSchema(BaseModel):
    id: int
    tool_type: str
    target: str
    summary: str
    status: str
    risk_level: str
    created_at: str
    details: Optional[Dict[str, Any]] = None
