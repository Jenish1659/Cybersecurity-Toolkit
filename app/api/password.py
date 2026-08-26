from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, Field
from app.services.password_service import audit_password
from app.services.ai_service import generate_security_analysis
from app.db.database import save_scan_record

router = APIRouter(prefix="/api/password", tags=["Password Auditor"])

class PasswordAuditRequest(BaseModel):
    password: str = Field(..., description="Password to evaluate (zero-storage in-memory processing)")

@router.post("/audit")
async def audit_password_endpoint(req: PasswordAuditRequest):
    try:
        results = audit_password(req.password)
        
        # AI Threat Assessment
        ai_insights = generate_security_analysis(
            module_type="password_checker",
            finding_summary=f"Password evaluated. Strength: {results['strength']}, Entropy: {results['entropy_bits']} bits.",
            raw_data=results
        )
        results["ai_analysis"] = ai_insights

        # Save sanitized metadata to history (ZERO-STORAGE of plaintext password)
        risk = "HIGH" if results["strength"] in ("VERY_WEAK", "WEAK") else "LOW"
        sanitized_details = {k: v for k, v in results.items() if k != "password"}
        
        save_scan_record(
            tool_type="PASSWORD_AUDITOR",
            target="Sanitized Credential Audit",
            summary=f"Strength: {results['strength']} ({results['score']}/100) - Entropy: {results['entropy_bits']} bits",
            status="COMPLETED",
            risk_level=risk,
            details=sanitized_details
        )

        return results
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Failed to audit password: {str(e)}")
