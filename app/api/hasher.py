from fastapi import APIRouter, UploadFile, File, Form, HTTPException
from pydantic import BaseModel, Field
from typing import Optional
from app.services.hash_service import calculate_hashes_from_stream, calculate_hashes_for_text
from app.services.ai_service import generate_security_analysis
from app.db.database import save_scan_record

router = APIRouter(prefix="/api/hasher", tags=["File Hasher"])

class TextHashRequest(BaseModel):
    text: str = Field(..., description="String text to hash")
    expected_hash: Optional[str] = Field(None, description="Optional expected hash to verify against")

@router.post("/file")
async def hash_file_endpoint(
    file: UploadFile = File(...),
    expected_hash: Optional[str] = Form(None)
):
    try:
        # Stream file to compute hash
        results = calculate_hashes_from_stream(file.file, expected_hash)
        results["filename"] = file.filename
        
        # AI Insight
        ai_insights = generate_security_analysis(
            module_type="file_hasher",
            finding_summary=f"File {file.filename} hashed. Integrity status: {results['integrity_status']}.",
            raw_data=results
        )
        results["ai_analysis"] = ai_insights

        # Save to database
        risk = "HIGH" if results["integrity_status"] == "TAMPERED / MISMATCH" else "INFO"
        record_id = save_scan_record(
            tool_type="FILE_HASHER",
            target=file.filename or "Uploaded File",
            summary=f"SHA-256: {results['hashes']['sha256'][:16]}... ({results['integrity_status']})",
            status="COMPLETED",
            risk_level=risk,
            details=results
        )
        results["record_id"] = record_id

        return results
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Failed to process file: {str(e)}")

@router.post("/text")
async def hash_text_endpoint(req: TextHashRequest):
    try:
        results = calculate_hashes_for_text(req.text, req.expected_hash)
        ai_insights = generate_security_analysis(
            module_type="file_hasher",
            finding_summary=f"Text string hashed ({req.text[:20]}...).",
            raw_data=results
        )
        results["ai_analysis"] = ai_insights

        record_id = save_scan_record(
            tool_type="FILE_HASHER",
            target=f"Text: {req.text[:25]}..." if len(req.text) > 25 else f"Text: {req.text}",
            summary=f"SHA-256: {results['hashes']['sha256'][:16]}...",
            status="COMPLETED",
            risk_level="INFO",
            details=results
        )
        results["record_id"] = record_id

        return results
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Failed to hash text: {str(e)}")
