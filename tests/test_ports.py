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
    assert "security_status" in scan_res
    assert "hack_chance" in scan_res
    assert "access_verdict" in scan_res

def test_port_scan_secure_when_no_open_ports():
    """Verify that when 0 ports are open, the status is SECURE and hack chance is MINIMAL."""
    scan_res = run_port_scan("127.0.0.1", port_input=[65438, 65439], timeout=0.2)
    if scan_res["open_count"] == 0:
        assert scan_res["security_status"] == "SECURE"
        assert scan_res["hack_chance"] == "MINIMAL"
        assert "SECURE" in scan_res["access_verdict"]
        assert "cannot easily access" in scan_res["access_verdict"]

def test_ai_advisor_port_threat_intelligence_and_attack_pathway():
    """Verify deep threat intelligence and 5-stage attack pathway for critical open ports."""
    from app.services.ai_service import generate_security_analysis

    mock_raw_data = {
        "target": "target.corp.local",
        "open_ports": [
            {"port": 445, "service": "MICROSOFT-DS", "banner": "Windows SMBv1", "status": "OPEN"},
            {"port": 6379, "service": "REDIS", "banner": "Redis 5.0", "status": "OPEN"},
            {"port": 80, "service": "HTTP", "banner": "Apache", "status": "OPEN"}
        ]
    }

    ai = generate_security_analysis("port_scanner", "Test Scan", mock_raw_data)
    
    assert ai["risk_level"] == "CRITICAL"
    assert "CRITICAL" in ai["executive_summary"]
    assert "chances to get hacked" in ai["executive_summary"]

    # Verify 5-stage Adversary Attack Pathway
    pathway = ai["attack_pathway"]
    assert len(pathway) == 5
    assert pathway[0]["stage_number"] == 1
    assert "Reconnaissance" in pathway[0]["stage_name"]
    assert pathway[0]["mitre_id"] == "T1046"

    # Stage 3 should detail the critical breach vector
    assert pathway[2]["stage_number"] == 3
    assert "Initial Foothold & Breach Vector" in pathway[2]["stage_name"]
    assert len(pathway[2]["adversary_actions"]) > 20
    assert len(pathway[2]["defense_countermeasure"]) > 20

    # Stage 5 Impact
    assert pathway[4]["stage_number"] == 5
    assert "Exfiltration & Ransomware" in pathway[4]["stage_name"]

    # Verify Deep Port Threat Profiles
    profiles = ai["port_threat_profiles"]
    assert len(profiles) == 3

    # Check SMB profile
    smb_prof = next(p for p in profiles if p["port"] == 445)
    assert smb_prof["severity"] == "CRITICAL"
    assert "SMB" in smb_prof["service_name"]
    assert len(smb_prof["cve_classes"]) > 0
    assert any("CVE-2017-0144" in c for c in smb_prof["cve_classes"])
    assert "hacker_attack_vector" in smb_prof
    assert len(smb_prof["hacker_attack_vector"]) > 40
    assert "hardening_guide" in smb_prof
    assert "Disable-WindowsOptionalFeature" in smb_prof["hardening_guide"] or "Block" in smb_prof["hardening_guide"]

    # Check Redis profile
    redis_prof = next(p for p in profiles if p["port"] == 6379)
    assert redis_prof["severity"] == "CRITICAL"
    assert "authorized_keys" in redis_prof["hacker_attack_vector"] or "cron" in redis_prof["hacker_attack_vector"]

    # Verify MITRE ATT&CK Mapping
    mitre_mapping = ai["mitre_attack_mapping"]
    assert len(mitre_mapping) >= 3
    assert any("T1046" in m for m in mitre_mapping)
    assert any("T1210" in m or "T1190" in m for m in mitre_mapping)

def test_ai_advisor_port_scan_zero_open_ports():
    """Verify that when 0 ports are open, AI advisor generates resilient pathway and SECURE assessment."""
    from app.services.ai_service import generate_security_analysis

    mock_raw_data = {
        "target": "hardened-bastion.corp.local",
        "open_ports": []
    }

    ai = generate_security_analysis("port_scanner", "Zero Ports Open", mock_raw_data)
    assert ai["risk_level"] == "LOW"
    assert "SECURE" in ai["executive_summary"]
    assert "MINIMAL" in ai["threat_assessment"]
    assert len(ai["port_threat_profiles"]) == 0
    assert len(ai["attack_pathway"]) == 5
    assert "zero exposed" in ai["attack_pathway"][1]["adversary_actions"].lower() or "cannot grab" in ai["attack_pathway"][1]["adversary_actions"].lower()


