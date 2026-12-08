import pytest
from fastapi.testclient import TestClient
from app.main import app
from app.core.security import validate_target_safety

client = TestClient(app)

def test_ssrf_blocks_cloud_metadata_ip():
    """Verify that cloud metadata IP (169.254.169.254) is blocked by SSRF guard."""
    with pytest.raises(ValueError) as exc:
        validate_target_safety("169.254.169.254")
    assert "SSRF Protection Alert" in str(exc.value)

def test_ssrf_blocks_cloud_metadata_hostname():
    """Verify that cloud metadata hostnames are blocked."""
    with pytest.raises(ValueError) as exc:
        validate_target_safety("metadata.google.internal")
    assert "SSRF Protection Alert" in str(exc.value)

def test_ssrf_blocks_link_local_subnet():
    """Verify that IPv4 link-local range (169.254.0.0/16) is blocked."""
    with pytest.raises(ValueError) as exc:
        validate_target_safety("169.254.12.34")
    assert "SSRF Protection Alert" in str(exc.value)

def test_ssrf_allows_public_target():
    """Verify that standard public targets are allowed."""
    is_safe, resolved_ip = validate_target_safety("1.1.1.1")
    assert is_safe is True
    assert resolved_ip == "1.1.1.1"

def test_ssrf_blocks_private_when_disallowed():
    """Verify that private IP is blocked when allow_private=False."""
    with pytest.raises(ValueError) as exc:
        validate_target_safety("192.168.1.1", allow_private=False)
    assert "private/internal network addresses" in str(exc.value)

def test_rate_limit_headers_in_response():
    """Verify that rate limit headers are included in API responses."""
    response = client.get("/api/history")
    assert response.status_code == 200
    assert "x-ratelimit-limit" in response.headers
    assert "x-ratelimit-remaining" in response.headers

def test_history_export_csv_endpoint():
    """Verify that the CSV history export returns text/csv format."""
    response = client.get("/api/history/export/csv")
    assert response.status_code == 200
    assert "text/csv" in response.headers["content-type"]
    assert "attachment; filename=cybersecurity_toolkit_audit_export.csv" in response.headers["content-disposition"]
    
    first_line = response.text.splitlines()[0]
    assert "ID" in first_line
    assert "Tool Module" in first_line
    assert "Target" in first_line
    assert "Risk Level" in first_line

def test_ip_threat_intelligence_enrichment():
    """Verify that IP lookup includes threat intelligence and reputation scoring."""
    response = client.post("/api/ipinfo/lookup", json={"target": "1.1.1.1"})
    assert response.status_code == 200
    data = response.json()
    
    assert "threat_intel" in data
    threat = data["threat_intel"]
    assert "abuse_score" in threat
    assert "threat_category" in threat
    assert "verdict" in threat
    assert threat["threat_category"] in ("CLEAN", "SUSPICIOUS", "MALICIOUS")
