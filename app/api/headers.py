from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, Field
from app.services.header_service import audit_security_headers
from app.services.ai_service import generate_security_analysis
from app.db.database import save_scan_record

router = APIRouter(prefix="/api/headers", tags=["HTTP Security Headers"])

class HeaderScanRequest(BaseModel):
    url: str = Field(..., description="Target website URL (e.g. example.com, https://github.com)")

@router.post("/scan")
async def scan_headers_endpoint(req: HeaderScanRequest):
    try:
        results = audit_security_headers(req.url)
        
        # AI Threat Assessment
        ai_insights = generate_security_analysis(
            module_type="header_checker",
            finding_summary=f"HTTP Header scan for {results['url']} resulted in Grade {results['grade']} ({results['score']}/100).",
            raw_data=results
        )
        results["ai_analysis"] = ai_insights

        # Save to database
        risk = "HIGH" if results["grade"] in ("D", "F") else ("MEDIUM" if results["grade"] == "C" else "LOW")
        summary = f"Grade {results['grade']} ({results['score']}/100) - {results['present_count']} Present, {results['missing_count']} Missing"
        
        record_id = save_scan_record(
            tool_type="HEADER_CHECKER",
            target=results["url"],
            summary=summary,
            status="COMPLETED",
            risk_level=risk,
            details=results
        )
        results["record_id"] = record_id

        return results
    except ValueError as ve:
        raise HTTPException(status_code=400, detail=str(ve))
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Header scan failed: {str(e)}")
