import pytest
from app.services.log_service import analyze_log_content

SAMPLE_LOG_TEXT = """
Aug 26 04:12:01 server sshd[12431]: Failed password for invalid user admin from 192.168.1.105 port 43210 ssh2
Aug 26 04:12:03 server sshd[12432]: Failed password for invalid user admin from 192.168.1.105 port 43212 ssh2
Aug 26 04:12:05 server sshd[12434]: Failed password for invalid user root from 192.168.1.105 port 43214 ssh2
Aug 26 04:12:08 server sshd[12436]: Failed password for invalid user test from 192.168.1.105 port 43216 ssh2
198.51.100.45 - - [26/Aug/2026:10:05:12 +0000] "GET /login?user=admin' OR '1'='1 HTTP/1.1" 403 230
203.0.113.88 - - [26/Aug/2026:10:12:00 +0000] "GET /download?file=../../../../etc/passwd HTTP/1.1" 404 180
"""

def test_analyze_log_threat_detection():
    res = analyze_log_content(SAMPLE_LOG_TEXT, brute_force_threshold=3)
    assert res["total_lines_analyzed"] > 0
    assert res["total_threat_events"] > 0
    assert res["overall_severity"] in ("CRITICAL", "HIGH", "MEDIUM")
    
    # Check brute force detection for 192.168.1.105
    bf_ips = [b["ip"] for b in res["brute_force_detections"]]
    assert "192.168.1.105" in bf_ips
    
    # Check category breakdown
    assert "SQL Injection" in res["category_breakdown"]
    assert "Directory / Path Traversal" in res["category_breakdown"]
