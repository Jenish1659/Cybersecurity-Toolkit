from fastapi import APIRouter, Query, HTTPException
from fastapi.responses import JSONResponse
from typing import Optional
from app.db.database import get_scan_history, get_scan_record_by_id, clear_scan_history

router = APIRouter(prefix="/api/history", tags=["Scan History & Reports"])

@router.get("")
async def fetch_history(
    limit: int = Query(50, ge=1, le=500),
    tool_type: Optional[str] = Query(None, description="Filter by tool (PORT_SCANNER, FILE_HASHER, PASSWORD_AUDITOR, IP_INFO, HEADER_CHECKER, LOG_ANALYZER, or ALL)")
):
    records = get_scan_history(limit=limit, tool_type=tool_type)
    return {
        "count": len(records),
        "records": records
    }

@router.get("/{record_id}")
async def fetch_single_record(record_id: int):
    rec = get_scan_record_by_id(record_id)
    if not rec:
        raise HTTPException(status_code=404, detail="Scan record not found.")
    return rec

@router.delete("")
async def delete_all_history():
    deleted = clear_scan_history()
    return {
        "message": f"Successfully deleted {deleted} scan record(s).",
        "deleted_count": deleted
    }

@router.get("/export/json")
async def export_history_json():
    records = get_scan_history(limit=500)
    return JSONResponse(
        content={
            "report_title": "Cybersecurity Toolkit Audit Export",
            "total_records": len(records),
            "records": records
        },
        headers={"Content-Disposition": "attachment; filename=cybersecurity_toolkit_audit_export.json"}
    )
