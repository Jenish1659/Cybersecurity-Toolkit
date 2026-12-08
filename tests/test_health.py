from fastapi.testclient import TestClient
from app.main import app

client = TestClient(app)


def test_health_endpoint_and_security_headers():
    res = client.get("/health")
    assert res.status_code == 200
    data = res.json()
    assert data["status"] == "healthy"
    assert data["modules_active"] == 6
    assert res.headers.get("X-Content-Type-Options") == "nosniff"
    assert res.headers.get("X-Frame-Options") == "SAMEORIGIN"
