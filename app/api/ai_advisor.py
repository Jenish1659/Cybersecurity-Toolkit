from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, Field
from typing import Optional, Dict, Any
from app.services.ai_service import generate_security_analysis

router = APIRouter(prefix="/api/ai", tags=["AI Security Advisor"])

class CustomAnalysisRequest(BaseModel):
    module_type: str = Field(..., description="Target module (port_scanner, log_analyzer, header_checker, password_checker, file_hasher)")
    finding_summary: str = Field(..., description="Summary of the security finding or threat log")
    raw_data: Optional[Dict[str, Any]] = Field(default_factory=dict, description="Underlying telemetry or scan dictionary")
    api_key: Optional[str] = Field(None, description="Optional custom Gemini/OpenAI API key")

@router.post("/analyze")
async def analyze_security_event(req: CustomAnalysisRequest):
    try:
        analysis = generate_security_analysis(
            module_type=req.module_type,
            finding_summary=req.finding_summary,
            raw_data=req.raw_data or {},
            api_key=req.api_key
        )
        return analysis
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Analysis failed: {str(e)}")
