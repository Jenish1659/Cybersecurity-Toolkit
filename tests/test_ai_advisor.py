from fastapi.testclient import TestClient
from app.main import app

client = TestClient(app)


def test_ai_advisor_endpoint():
    res = client.post(
        "/api/ai/analyze",
        json={
            "module_type": "port_scanner",
            "finding_summary": "Port 445 open",
            "raw_data": {"target": "10.0.0.5", "open_ports": [{"port": 445, "banner": "SMB"}]},
        },
    )
    assert res.status_code == 200
    data = res.json()
    assert data["risk_level"] == "CRITICAL"
    assert len(data["attack_pathway"]) == 5
