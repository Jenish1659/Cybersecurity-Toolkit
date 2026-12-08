from app.utils.privacy import mask_sensitive_value, redact_password_payload


def test_mask_sensitive_value():
    assert mask_sensitive_value("supersecretkey", visible_chars=2) == "su**********ey"
    assert mask_sensitive_value("abc", visible_chars=2) == "***"
    assert mask_sensitive_value("") == ""


def test_redact_password_payload():
    payload = {"username": "admin", "password": "MyPassword123!", "api_key": "xyz"}
    redacted = redact_password_payload(payload)
    assert redacted["username"] == "admin"
    assert redacted["password"] == "[REDACTED]"
    assert redacted["api_key"] == "[REDACTED]"
