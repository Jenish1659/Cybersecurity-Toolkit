from fastapi.testclient import TestClient
from app.main import app

client = TestClient(app)


def test_auth_status_open_mode(monkeypatch):
    monkeypatch.delenv("TOOLKIT_API_KEY", raising=False)
    res = client.get("/api/auth/status")
    assert res.status_code == 200
    data = res.json()
    assert data["auth_enabled"] is False
    assert data["authenticated"] is True
    assert data["mode"] == "open"


def test_auth_status_api_key_mode(monkeypatch):
    monkeypatch.setenv("TOOLKIT_API_KEY", "secret-test-key")
    res_unauth = client.get("/api/auth/status")
    assert res_unauth.status_code == 401

    res_auth = client.get("/api/auth/status", headers={"X-API-Key": "secret-test-key"})
    assert res_auth.status_code == 200
    data = res_auth.json()
    assert data["auth_enabled"] is True
    assert data["authenticated"] is True
