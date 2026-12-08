from fastapi import APIRouter, HTTPException, Query, Response
from fastapi.responses import HTMLResponse, PlainTextResponse, JSONResponse
from pydantic import BaseModel, Field
from typing import Optional, Dict, Any

from app.db.database import get_scan_record_by_id, get_scan_history
from app.services.report_service import (
    generate_html_report,
    generate_markdown_report,
    generate_json_report,
    generate_batch_summary_html
)

router = APIRouter(prefix="/api/reports", tags=["Report Generator"])

class LiveReportRequest(BaseModel):
    tool_type: str = Field(..., description="Tool name (PORT_SCANNER, FILE_HASHER, PASSWORD_AUDITOR, IP_INFO, HEADER_CHECKER, LOG_ANALYZER)")
    target: str = Field(..., description="Target name / IP / filename / URL")
    summary: Optional[str] = Field("Live Scan Telemetry Execution", description="Brief summary")
    status: Optional[str] = Field("COMPLETED", description="Execution status")
    risk_level: Optional[str] = Field("INFO", description="Assessed risk level")
    details: Dict[str, Any] = Field(default_factory=dict, description="Full tool telemetry dictionary")
    format: Optional[str] = Field("html", description="Report format: 'html', 'markdown', or 'json'")
    download: Optional[bool] = Field(False, description="Whether to trigger file download attachment")

@router.get("/{record_id}")
async def get_report_by_record_id(
    record_id: int,
    format: str = Query("html", description="Output format: 'html', 'markdown', 'md', or 'json'"),
    download: bool = Query(False, description="Trigger browser download attachment")
):
    """Generates a professional report for any historical or completed scan record."""
    record = get_scan_record_by_id(record_id)
    if not record:
        raise HTTPException(status_code=404, detail=f"Scan record #{record_id} not found.")

    fmt = format.lower().strip()
    safe_tool = str(record.get("tool_type", "TOOL")).lower()

    if fmt == "html":
        content = generate_html_report(record)
        if download:
            return Response(
                content=content,
                media_type="text/html",
                headers={"Content-Disposition": f"attachment; filename=security_report_{safe_tool}_{record_id}.html"}
            )
        return HTMLResponse(content=content)

    elif fmt in ("markdown", "md"):
        content = generate_markdown_report(record)
        if download:
            return Response(
                content=content,
                media_type="text/markdown",
                headers={"Content-Disposition": f"attachment; filename=security_report_{safe_tool}_{record_id}.md"}
            )
        return PlainTextResponse(content=content, media_type="text/markdown")

    elif fmt == "json":
        data = generate_json_report(record)
        if download:
            return JSONResponse(
                content=data,
                headers={"Content-Disposition": f"attachment; filename=security_report_{safe_tool}_{record_id}.json"}
            )
        return JSONResponse(content=data)

    else:
        raise HTTPException(status_code=400, detail=f"Unsupported format '{format}'. Supported formats: 'html', 'markdown', 'json'.")

@router.post("/generate")
async def generate_live_report(req: LiveReportRequest):
    """Generates an on-the-fly report directly from active telemetry without requiring database storage."""
    record = {
        "id": "LIVE",
        "tool_type": req.tool_type,
        "target": req.target,
        "summary": req.summary,
        "status": req.status,
        "risk_level": req.risk_level,
        "details": req.details
    }

    fmt = (req.format or "html").lower().strip()
    safe_tool = str(req.tool_type).lower()

    if fmt == "html":
        content = generate_html_report(record)
        if req.download:
            return Response(
                content=content,
                media_type="text/html",
                headers={"Content-Disposition": f"attachment; filename=security_report_{safe_tool}_live.html"}
            )
        return HTMLResponse(content=content)

    elif fmt in ("markdown", "md"):
        content = generate_markdown_report(record)
        if req.download:
            return Response(
                content=content,
                media_type="text/markdown",
                headers={"Content-Disposition": f"attachment; filename=security_report_{safe_tool}_live.md"}
            )
        return PlainTextResponse(content=content, media_type="text/markdown")

    elif fmt == "json":
        data = generate_json_report(record)
        if req.download:
            return JSONResponse(
                content=data,
                headers={"Content-Disposition": f"attachment; filename=security_report_{safe_tool}_live.json"}
            )
        return JSONResponse(content=data)

    else:
        raise HTTPException(status_code=400, detail=f"Unsupported format '{req.format}'. Supported formats: 'html', 'markdown', 'json'.")

@router.get("/batch/summary")
async def get_batch_summary_report(
    limit: int = Query(100, ge=1, le=500),
    download: bool = Query(False)
):
    """Generates a consolidated multi-scan executive summary report across all historical records."""
    records = get_scan_history(limit=limit)
    content = generate_batch_summary_html(records)
    if download:
        return Response(
            content=content,
            media_type="text/html",
            headers={"Content-Disposition": "attachment; filename=consolidated_soc_audit_summary.html"}
        )
    return HTMLResponse(content=content)
