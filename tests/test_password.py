import pytest
from app.services.password_service import (
    calculate_shannon_entropy,
    calculate_keyspace_entropy,
    audit_password
)

def test_weak_password_audit():
    res = audit_password("123456")
    assert res["strength"] in ("VERY_WEAK", "WEAK")
    assert res["score"] < 40
    assert any("length" in r.lower() or "common" in r.lower() for r in res["recommendations"])

def test_strong_password_audit():
    res = audit_password("X9#kLm$82@qP!vWz_99")
    assert res["strength"] in ("STRONG", "VERY_STRONG")
    assert res["score"] >= 80
    assert res["entropy_bits"] > 80

def test_empty_password():
    res = audit_password("")
    assert res["strength"] == "EMPTY"
    assert res["score"] == 0

def test_shannon_entropy_calculation():
    e1 = calculate_shannon_entropy("aaaaaa")
    e2 = calculate_shannon_entropy("abcdef")
    assert e2 > e1
