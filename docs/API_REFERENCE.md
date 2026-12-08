# API Reference

Interactive OpenAPI/Swagger documentation is available at `/docs` and ReDoc at `/redoc` when running the server.

## Core Endpoints
- `GET /health` — Service health check
- `GET /api/auth/status` — Authentication mode status
- `POST /api/ports/scan` — TCP port scan + AI attack-path modeling
- `POST /api/hasher/file` / `POST /api/hasher/text` — Cryptographic hashing
- `POST /api/password/audit` — Zero-storage password entropy audit
- `POST /api/ipinfo/lookup` — IP geolocation & threat reputation
- `POST /api/headers/audit` — HTTP security headers grading
- `POST /api/logs/file` / `POST /api/logs/text` — Log threat & anomaly detection
- `GET /api/history` & `GET /api/history/export/csv` — Audit history & CSV export
- `GET /api/reports/{record_id}` — HTML/PDF, Markdown, & JSON reports
