import pytest
from app.services.ip_service import analyze_ip_address

def test_analyze_localhost_ipv4():
    res = analyze_ip_address("127.0.0.1")
    assert res["primary_ip"] == "127.0.0.1"
    assert res["is_loopback"] is True
    assert res["version"] == "IPv4"
    assert "Loopback" in res["ip_type"]

def test_analyze_private_ip():
    res = analyze_ip_address("192.168.1.1")
    assert res["is_private"] is True
    assert "Private" in res["ip_type"]

def test_analyze_public_dns():
    res = analyze_ip_address("8.8.8.8")
    assert res["primary_ip"] == "8.8.8.8"
    assert res["is_global"] is True
    assert "geo" in res

def test_invalid_target():
    with pytest.raises(ValueError):
        analyze_ip_address("invalid...address...999999")
