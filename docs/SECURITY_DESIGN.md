# Security Design

- Input validation via Pydantic schemas (`app/schemas/`).
- SSRF guardrails in `app/core/security.py`.
- Non-root container execution (`appuser`, UID 1001) in `Dockerfile`.
- Static AST security scanning via `bandit -r app/ -ll` in CI.
