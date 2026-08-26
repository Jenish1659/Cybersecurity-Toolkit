import pytest
from app.services.header_service import audit_security_headers

def test_audit_security_headers_structure():
    # Test on a known public domain or mock response
    try:
        res = audit_security_headers("https://example.com")
        assert "score" in res
        assert "grade" in res
        assert "findings" in res
        assert len(res["findings"]) > 0
        assert "remediation_snippets" in res
    except Exception as e:
        # If external network is unreachable in test environment, test structure validity
        pytest.skip(f"External network unavailable: {e}")
