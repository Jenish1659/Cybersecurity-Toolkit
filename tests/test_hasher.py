import io
import pytest
from app.services.hash_service import calculate_hashes_from_stream, calculate_hashes_for_text

def test_calculate_hashes_for_text():
    text = "cybersecurity-toolkit-test"
    res = calculate_hashes_for_text(text)
    assert "sha256" in res["hashes"]
    assert "md5" in res["hashes"]
    assert len(res["hashes"]["sha256"]) == 64
    assert len(res["hashes"]["md5"]) == 32

def test_hash_integrity_verification_match():
    text = "hello-world"
    initial = calculate_hashes_for_text(text)
    expected_sha256 = initial["hashes"]["sha256"]

    stream = io.BytesIO(text.encode("utf-8"))
    res = calculate_hashes_from_stream(stream, expected_hash=expected_sha256)
    assert res["match_status"] == "MATCH"
    assert res["integrity_status"] == "VERIFIED"

def test_hash_integrity_verification_mismatch():
    stream = io.BytesIO(b"tampered payload content")
    res = calculate_hashes_from_stream(stream, expected_hash="0000000000000000000000000000000000000000000000000000000000000000")
    assert res["match_status"] == "MISMATCH"
    assert res["integrity_status"] == "TAMPERED / MISMATCH"
