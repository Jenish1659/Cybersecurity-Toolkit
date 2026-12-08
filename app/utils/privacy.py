"""Privacy and zero-storage redaction helpers."""

from typing import Dict, Any


def mask_sensitive_value(value: str, visible_chars: int = 2) -> str:
    """Masks a secret string, preserving at most `visible_chars` at each end."""
    if not value:
        return ""
    if len(value) <= visible_chars * 2:
        return "*" * len(value)
    return f"{value[:visible_chars]}{'*' * (len(value) - visible_chars * 2)}{value[-visible_chars:]}"


def redact_password_payload(payload: Dict[str, Any]) -> Dict[str, Any]:
    """Returns a copy of payload with any raw password fields redacted."""
    redacted = dict(payload)
    for key in ("password", "secret", "api_key", "token"):
        if key in redacted and redacted[key]:
            redacted[key] = "[REDACTED]"
    return redacted
