import pytest
from fastapi.testclient import TestClient
from app.main import app
from app.db.database import init_db, save_scan_record
from app.services.report_service import (
    generate_html_report,
    generate_markdown_report,
    generate_json_report,
    generate_batch_summary_html
)

client = TestClient(app)

@pytest.fixture(autouse=True)
def setup_database():
    init_db()

def test_generate_html_report_port_scanner():
    record = {
        "id": 1,
        "tool_type": "PORT_SCANNER",
        "target": "127.0.0.1",
        "summary": "Scanned 5 ports, found 1 open.",
        "status": "COMPLETED",
        "risk_level": "LOW",
        "created_at": "2026-08-26T12:00:00Z",
        "details": {
            "target": "127.0.0.1",
            "total_scanned": 5,
            "open_count": 1,
            "duration_seconds": 0.12,
            "results": [
                {"port": 80, "service": "HTTP", "status": "OPEN", "latency_ms": 1.2, "banner": "Apache/2.4"}
            ],
            "ai_analysis": {
                "executive_summary": "Single web service exposed.",
                "threat_assessment": "Standard port.",
                "actionable_recommendations": ["Enable WAF firewall"]
            }
        }
    }

    html_out = generate_html_report(record)
    assert "<!DOCTYPE html>" in html_out
    assert "Port Scanner" in html_out
    assert "127.0.0.1" in html_out
    assert "Apache/2.4" in html_out
    assert "Enable WAF firewall" in html_out

def test_generate_markdown_report_hasher():
    record = {
        "id": 2,
        "tool_type": "FILE_HASHER",
        "target": "important_doc.pdf",
        "summary": "SHA-256 integrity verified.",
        "status": "COMPLETED",
        "risk_level": "INFO",
        "created_at": "2026-08-26T12:00:00Z",
        "details": {
            "file_size_formatted": "1.25 MB",
            "integrity_status": "VERIFIED",
            "hashes": {
                "sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
                "md5": "d41d8cd98f00b204e9800998ecf8427e"
            }
        }
    }

    md_out = generate_markdown_report(record)
    assert "# 🔐 Security Audit Report: Cryptographic File Hasher" in md_out
    assert "important_doc.pdf" in md_out
    assert "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855" in md_out

def test_generate_json_report():
    record = {
        "id": 3,
        "tool_type": "PASSWORD_AUDITOR",
        "target": "Sanitized Audit",
        "summary": "Score 95/100",
        "status": "COMPLETED",
        "risk_level": "LOW",
        "details": {
            "strength": "VERY_STRONG",
            "entropy_bits": 85.2
        }
    }
    json_out = generate_json_report(record)
    assert json_out["report_metadata"]["report_id"] == "SEC-AUDIT-3"
    assert json_out["telemetry"]["strength"] == "VERY_STRONG"

def test_generate_batch_summary_html():
    records = [
        {"id": 1, "tool_type": "PORT_SCANNER", "target": "127.0.0.1", "summary": "Scanned 1 port", "risk_level": "LOW", "created_at": "2026-08-26T12:00:00Z"},
        {"id": 2, "tool_type": "LOG_ANALYZER", "target": "auth.log", "summary": "Detected 3 brute force IPs", "risk_level": "CRITICAL", "created_at": "2026-08-26T12:05:00Z"}
    ]
    batch_html = generate_batch_summary_html(records)
    assert "Consolidated SOC Audit Log" in batch_html
    assert "CRITICAL FINDINGS" in batch_html
    assert "auth.log" in batch_html

def test_api_report_by_record_id_endpoints():
    # Save a test record
    record_id = save_scan_record(
        tool_type="HEADER_CHECKER",
        target="https://example.com",
        summary="Grade A (90/100)",
        status="COMPLETED",
        risk_level="LOW",
        details={
            "grade": "A",
            "score": 90,
            "present_count": 5,
            "missing_count": 1,
            "findings": [
                {"header": "Strict-Transport-Security", "status": "PRESENT", "value": "max-age=31536000"}
            ]
        }
    )

    # 1. HTML Format
    res_html = client.get(f"/api/reports/{record_id}?format=html")
    assert res_html.status_code == 200
    assert "text/html" in res_html.headers["content-type"]
    assert "https://example.com" in res_html.text

    # 2. Markdown Format
    res_md = client.get(f"/api/reports/{record_id}?format=markdown")
    assert res_md.status_code == 200
    assert "Security Audit Report" in res_md.text

    # 3. JSON Format with download attachment header
    res_json = client.get(f"/api/reports/{record_id}?format=json&download=true")
    assert res_json.status_code == 200
    assert "attachment" in res_json.headers.get("content-disposition", "")
    data = res_json.json()
    assert data["report_metadata"]["tool_type"] == "HEADER_CHECKER"

def test_api_live_report_generation():
    payload = {
        "tool_type": "LOG_ANALYZER",
        "target": "live_nginx.log",
        "summary": "Live SQLi Attempt Blocked",
        "status": "COMPLETED",
        "risk_level": "CRITICAL",
        "details": {
            "overall_severity": "CRITICAL",
            "category_breakdown": {"SQL Injection": 4},
            "top_attackers": [{"ip": "198.51.100.45", "threat_score": 90, "risk_level": "CRITICAL", "failed_logins": 0, "attack_types": ["SQL Injection"]}]
        },
        "format": "html"
    }

    res = client.post("/api/reports/generate", json=payload)
    assert res.status_code == 200
    assert "text/html" in res.headers["content-type"]
    assert "live_nginx.log" in res.text
    assert "198.51.100.45" in res.text

def test_api_batch_summary_report():
    res = client.get("/api/reports/batch/summary")
    assert res.status_code == 200
    assert "text/html" in res.headers["content-type"]
    assert "Consolidated SOC Audit Log" in res.text
