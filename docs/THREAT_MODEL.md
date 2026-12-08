# Threat Model

## Defensive Controls
- **SSRF**: Mitigated by `validate_target_safety()` blocking cloud metadata IPs (`169.254.169.254`, `metadata.google.internal`) and link-local ranges.
- **API Abuse / DoS**: Mitigated by `SlidingWindowRateLimiterMiddleware`.
- **XSS / Clickjacking**: Mitigated by `SecurityHeadersMiddleware` and HTML escaping in `report_service.py` and `app.js`.
- **Credential Exposure**: Password Auditor operates with zero-storage guarantees.
