import sqlite3
import json
from datetime import datetime, timezone
from typing import List, Dict, Any, Optional
from app.core.config import DB_PATH

def get_connection() -> sqlite3.Connection:
    """Returns a SQLite connection with row factory configured."""
    conn = sqlite3.connect(str(DB_PATH), check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    return conn

def init_db():
    """Initializes the database schema if not exists."""
    with get_connection() as conn:
        cursor = conn.cursor()
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS scan_history (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                tool_type TEXT NOT NULL,
                target TEXT NOT NULL,
                summary TEXT NOT NULL,
                status TEXT NOT NULL,
                risk_level TEXT DEFAULT 'INFO',
                details_json TEXT NOT NULL,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
        """)
        cursor.execute("""
            CREATE INDEX IF NOT EXISTS idx_history_tool ON scan_history(tool_type);
        """)
        cursor.execute("""
            CREATE INDEX IF NOT EXISTS idx_history_created ON scan_history(created_at DESC);
        """)
        conn.commit()

def save_scan_record(
    tool_type: str,
    target: str,
    summary: str,
    status: str,
    risk_level: str,
    details: Dict[str, Any]
) -> int:
    """Saves a scan execution result into SQLite."""
    with get_connection() as conn:
        cursor = conn.cursor()
        cursor.execute("""
            INSERT INTO scan_history (tool_type, target, summary, status, risk_level, details_json, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?)
        """, (
            tool_type,
            target,
            summary,
            status,
            risk_level,
            json.dumps(details),
            datetime.now(timezone.utc).isoformat()
        ))
        conn.commit()
        return cursor.lastrowid

def get_scan_history(limit: int = 50, tool_type: Optional[str] = None) -> List[Dict[str, Any]]:
    """Retrieves recent scan records."""
    with get_connection() as conn:
        cursor = conn.cursor()
        if tool_type and tool_type != "ALL":
            cursor.execute("""
                SELECT id, tool_type, target, summary, status, risk_level, details_json, created_at
                FROM scan_history
                WHERE tool_type = ?
                ORDER BY id DESC
                LIMIT ?
            """, (tool_type, limit))
        else:
            cursor.execute("""
                SELECT id, tool_type, target, summary, status, risk_level, details_json, created_at
                FROM scan_history
                ORDER BY id DESC
                LIMIT ?
            """, (limit,))
        
        rows = cursor.fetchall()
        results = []
        for r in rows:
            results.append({
                "id": r["id"],
                "tool_type": r["tool_type"],
                "target": r["target"],
                "summary": r["summary"],
                "status": r["status"],
                "risk_level": r["risk_level"],
                "details": json.loads(r["details_json"]),
                "created_at": r["created_at"]
            })
        return results

def get_scan_record_by_id(record_id: int) -> Optional[Dict[str, Any]]:
    """Retrieves a single scan record by ID."""
    with get_connection() as conn:
        cursor = conn.cursor()
        cursor.execute("""
            SELECT id, tool_type, target, summary, status, risk_level, details_json, created_at
            FROM scan_history
            WHERE id = ?
        """, (record_id,))
        row = cursor.fetchone()
        if not row:
            return None
        return {
            "id": row["id"],
            "tool_type": row["tool_type"],
            "target": row["target"],
            "summary": row["summary"],
            "status": row["status"],
            "risk_level": row["risk_level"],
            "details": json.loads(row["details_json"]),
            "created_at": row["created_at"]
        }

def clear_scan_history() -> int:
    """Clears all historical scan records."""
    with get_connection() as conn:
        cursor = conn.cursor()
        cursor.execute("DELETE FROM scan_history")
        deleted = cursor.rowcount
        conn.commit()
        return deleted
