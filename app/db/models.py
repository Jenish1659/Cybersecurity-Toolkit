"""Database record models for SQLite persistence."""

from dataclasses import dataclass, field
from typing import Dict, Any, Optional


@dataclass
class ScanRecord:
    """Represents a persisted security scan or audit record."""

    tool_type: str
    target: str
    summary: str
    status: str = "COMPLETED"
    risk_level: str = "INFO"
    details: Dict[str, Any] = field(default_factory=dict)
    id: Optional[int] = None
    created_at: Optional[str] = None
