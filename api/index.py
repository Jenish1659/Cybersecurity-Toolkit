import sys
from pathlib import Path

# Ensure project root is in sys.path for Vercel serverless runtime
ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from app.main import app  # noqa: E402
from app.db.database import init_db  # noqa: E402

# Initialize SQLite schema in /tmp/data on cold start
init_db()
