"""Audit logging service for recording scan telemetry."""

from typing import Dict, Any
from app.db.database import save_scan_record
from app.core.logger import get_logger

logger = get_logger("toolkit.audit")


def record_audit_event(
    tool_type: str,
    target: str,
    summary: str,
    details: Dict[str, Any],
    status: str = "COMPLETED",
    risk_level: str = "INFO",
) -> int:
    """Persists an audit event to the database and logs it."""
    record_id = save_scan_record(
        tool_type=tool_type,
        target=target,
        summary=summary,
        details=details,
        status=status,
        risk_level=risk_level,
    )
    logger.info("Audit recorded [%s] #%s target=%s risk=%s", tool_type, record_id, target, risk_level)
    return record_id
