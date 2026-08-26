import pytest
from fastapi.testclient import TestClient
from app.main import app
from app.db.database import init_db

client = TestClient(app)

@pytest.fixture(autouse=True)
def setup_db():
    init_db()

def test_health_check_endpoint():
    response = client.get("/health")
    assert response.status_code == 200
    data = response.json()
    assert data["status"] == "healthy"
    assert data["modules_active"] == 6

def test_api_port_scan_endpoint():
    response = client.post("/api/ports/scan", json={"target": "127.0.0.1", "ports": "65430", "timeout": 0.2})
    assert response.status_code == 200
    data = response.json()
    assert data["target"] == "127.0.0.1"
    assert "ai_analysis" in data

def test_api_text_hasher_endpoint():
    response = client.post("/api/hasher/text", json={"text": "resume-project-test"})
    assert response.status_code == 200
    data = response.json()
    assert "sha256" in data["hashes"]

def test_api_password_audit_endpoint():
    response = client.post("/api/password/audit", json={"password": "Testing_Cyber_Password_123!"})
    assert response.status_code == 200
    data = response.json()
    assert data["strength"] in ("STRONG", "VERY_STRONG")
    assert "entropy_bits" in data

def test_api_ipinfo_endpoint():
    response = client.post("/api/ipinfo/lookup", json={"target": "1.1.1.1"})
    assert response.status_code == 200
    data = response.json()
    assert data["primary_ip"] == "1.1.1.1"

def test_api_log_text_endpoint():
    log_sample = "Aug 26 04:12:01 server sshd[12431]: Failed password for invalid user admin from 192.168.1.100 port 43210 ssh2\nAug 26 04:12:02 server sshd[12432]: Failed password for invalid user admin from 192.168.1.100 port 43212 ssh2\nAug 26 04:12:03 server sshd[12433]: Failed password for invalid user admin from 192.168.1.100 port 43214 ssh2"
    response = client.post("/api/logs/text", json={"log_text": log_sample, "brute_force_threshold": 3})
    assert response.status_code == 200
    data = response.json()
    assert data["total_lines_analyzed"] == 3
    assert len(data["brute_force_detections"]) == 1

def test_api_history_and_export():
    # Fetch history
    res = client.get("/api/history")
    assert res.status_code == 200
    data = res.json()
    assert "records" in data

    # Export json
    export_res = client.get("/api/history/export/json")
    assert export_res.status_code == 200
    assert "application/json" in export_res.headers["content-type"]
