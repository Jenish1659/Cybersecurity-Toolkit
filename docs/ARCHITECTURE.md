# Architecture Overview

## Layered Design
- **API Layer (`app/api/`)**: FastAPI routers (`router.py`, `health.py`, `auth.py`, and module endpoints).
- **Middleware (`app/middleware/`)**: Rate limiting, security headers, request logging, and optional API key auth.
- **Schemas (`app/schemas/`)**: Pydantic request/response contracts.
- **Services (`app/services/`)**: Port scanner, log analyzer, header auditor, IP intelligence, file hasher, password auditor, AI threat advisor, and report generator.
- **Database (`app/db/`)**: SQLite WAL persistence for scan history.
- **Frontend (`app/static/`)**: Single-page SOC dashboard.
