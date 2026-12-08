from fastapi import APIRouter, Query, HTTPException, Response
from fastapi.responses import JSONResponse
import csv
import io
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

@router.get("/export/csv")
async def export_history_csv():
    records = get_scan_history(limit=1000)
    output = io.StringIO()
    writer = csv.writer(output, quoting=csv.QUOTE_MINIMAL)
    
    # CSV Header
    writer.writerow(["ID", "Tool Module", "Target", "Summary", "Status", "Risk Level", "Timestamp (UTC)"])
    
    for r in records:
        writer.writerow([
            r.get("id", ""),
            r.get("tool_type", ""),
            r.get("target", ""),
            r.get("summary", ""),
            r.get("status", ""),
            r.get("risk_level", ""),
            r.get("created_at", "")
        ])
    
    csv_content = output.getvalue()
    output.close()
    
    return Response(
        content=csv_content,
        media_type="text/csv",
        headers={"Content-Disposition": "attachment; filename=cybersecurity_toolkit_audit_export.csv"}
    )

