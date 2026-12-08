from fastapi import APIRouter, UploadFile, File, Form, HTTPException
from pydantic import BaseModel, Field
from typing import Optional
from app.services.log_service import analyze_log_content
from app.services.ai_service import generate_security_analysis
from app.db.database import save_scan_record

router = APIRouter(prefix="/api/logs", tags=["Log Threat Analyzer"])

class TextLogRequest(BaseModel):
    log_text: str = Field(..., description="Raw text of log lines to analyze")
    brute_force_threshold: Optional[int] = Field(3, description="Threshold for failed login attempts")

@router.post("/upload")
async def upload_log_endpoint(
    file: UploadFile = File(...),
    brute_force_threshold: int = Form(3)
):
    try:
        content_bytes = await file.read()
        log_text = content_bytes.decode("utf-8", errors="ignore")
        
        results = analyze_log_content(log_text, brute_force_threshold)
        results["filename"] = file.filename
        
        # AI Threat Intelligence
        ai_insights = generate_security_analysis(
            module_type="log_analyzer",
            finding_summary=f"Log file {file.filename} analyzed. Threat level: {results['overall_severity']}.",
            raw_data=results
        )
        results["ai_analysis"] = ai_insights

        # Save to database
        summary = f"Severity: {results['overall_severity']} | {results['total_threat_events']} Threat Events | {len(results['brute_force_detections'])} Brute-force IPs"
        record_id = save_scan_record(
            tool_type="LOG_ANALYZER",
            target=file.filename or "Log Upload",
            summary=summary,
            status="COMPLETED",
            risk_level=results["overall_severity"],
            details=results
        )
        results["record_id"] = record_id

        return results
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Failed to analyze log file: {str(e)}")

@router.post("/text")
async def text_log_endpoint(req: TextLogRequest):
    try:
        results = analyze_log_content(req.log_text, req.brute_force_threshold or 3)
        ai_insights = generate_security_analysis(
            module_type="log_analyzer",
            finding_summary=f"Raw log text analyzed. Threat level: {results['overall_severity']}.",
            raw_data=results
        )
        results["ai_analysis"] = ai_insights

        summary = f"Severity: {results['overall_severity']} | {results['total_threat_events']} Threat Events"
        record_id = save_scan_record(
            tool_type="LOG_ANALYZER",
            target="Raw Log Text Snippet",
            summary=summary,
            status="COMPLETED",
            risk_level=results["overall_severity"],
            details=results
        )
        results["record_id"] = record_id

        return results
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Failed to analyze log text: {str(e)}")
