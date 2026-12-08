from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, Field
from typing import Optional, Union, List
from app.services.port_scanner import run_port_scan
from app.services.ai_service import generate_security_analysis
from app.db.database import save_scan_record

router = APIRouter(prefix="/api/ports", tags=["Port Scanner"])

class PortScanRequest(BaseModel):
    target: str = Field(..., description="Target hostname or IPv4 address (e.g. 127.0.0.1, scanme.nmap.org)")
    ports: Optional[str] = Field("quick", description="Port range or comma-separated list (e.g. 'quick', '80,443', '20-100')")
    timeout: Optional[float] = Field(0.8, description="Socket timeout in seconds")

@router.post("/scan")
async def scan_ports_endpoint(req: PortScanRequest):
    try:
        results = run_port_scan(
            target=req.target,
            port_input=req.ports or "quick",
            timeout=req.timeout or 0.8
        )
        
        # Generate AI Threat Assessment
        ai_insights = generate_security_analysis(
            module_type="port_scanner",
            finding_summary=f"Port scan on {results['target']} found {results['open_count']} open ports.",
            raw_data=results
        )
        results["ai_analysis"] = ai_insights

        # Save to database history
        summary = f"[{results['security_status']}] Found {results['open_count']} open port(s). Hack Risk: {results['hack_chance']}."
        record_id = save_scan_record(
            tool_type="PORT_SCANNER",
            target=results["target"],
            summary=summary,
            status="COMPLETED",
            risk_level=results["risk_level"],
            details=results
        )
        results["record_id"] = record_id
        
        return results
    except ValueError as ve:
        raise HTTPException(status_code=400, detail=str(ve))
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Port scan failed: {str(e)}")
