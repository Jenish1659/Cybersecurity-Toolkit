import pytest
from app.services.port_scanner import parse_port_input, scan_single_port, run_port_scan

def test_parse_port_input_presets():
    ports = parse_port_input("quick")
    assert len(ports) > 0
    assert 80 in ports
    assert 443 in ports

def test_parse_port_input_list_and_range():
    ports = parse_port_input("22, 80, 8080-8082")
    assert ports == [22, 80, 8080, 8081, 8082]

def test_scan_single_port_localhost():
    # Scan a standard non-open port or test service
    res = scan_single_port("127.0.0.1", 65432, timeout=0.2)
    assert res["port"] == 65432
    assert res["status"] in ("CLOSED", "FILTERED", "OPEN")
    assert isinstance(res["latency_ms"], float)

def test_run_port_scan_localhost():
    scan_res = run_port_scan("127.0.0.1", port_input=[65430, 65431], timeout=0.2)
    assert scan_res["target"] == "127.0.0.1"
    assert scan_res["total_scanned"] == 2
    assert "risk_level" in scan_res
