# Privacy & Zero-Storage Policy

- **Password Auditor**: Passwords are evaluated in memory and never written to SQLite, logs, or disk.
- **Redaction Utilities**: `app/utils/privacy.py` provides `mask_sensitive_value` and `redact_password_payload` helpers.
