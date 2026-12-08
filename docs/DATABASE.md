# Database Design

- **Engine**: SQLite with Write-Ahead Logging (WAL) mode enabled (`data/toolkit_history.db`).
- **Primary Table**: `scan_history` storing `id`, `tool_type`, `target`, `summary`, `status`, `risk_level`, `details` (JSON), and `created_at`.
- **Models**: Defined in `app/db/models.py`.
