import pytest
from pathlib import Path
import app.core.config as config
import app.db.database as database

@pytest.fixture(autouse=True, scope="session")
def isolated_test_database(tmp_path_factory):
    """Isolates the SQLite database during testing so dummy test data is not stored in the production DB."""
    test_dir = tmp_path_factory.mktemp("test_data")
    test_db = test_dir / "test_toolkit_history.db"
    
    # Override DB_PATH for tests
    config.DB_PATH = test_db
    database.DB_PATH = test_db
    database.init_db()
    
    yield
