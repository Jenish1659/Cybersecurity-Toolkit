from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, Field
from app.services.ip_service import analyze_ip_address
from app.db.database import save_scan_record

router = APIRouter(prefix="/api/ipinfo", tags=["IP Intelligence"])

class IPQueryRequest(BaseModel):
    target: str = Field(..., description="IPv4/IPv6 address or Domain name (e.g. 8.8.8.8, 1.1.1.1, google.com)")

@router.post("/lookup")
async def ip_lookup_endpoint(req: IPQueryRequest):
    try:
        results = analyze_ip_address(req.target)
        
        geo = results.get("geo", {})
        summary = f"{results['primary_ip']} ({results['ip_type']}) - {geo.get('country', 'N/A')} - {geo.get('isp', 'N/A')}"
        
        record_id = save_scan_record(
            tool_type="IP_INFO",
            target=req.target,
            summary=summary,
            status="COMPLETED",
            risk_level="INFO",
            details=results
        )
        results["record_id"] = record_id

        return results
    except ValueError as ve:
        raise HTTPException(status_code=400, detail=str(ve))
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"IP lookup failed: {str(e)}")
