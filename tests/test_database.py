from app.db.database import save_scan_record, get_scan_history, get_scan_record_by_id
from app.db.models import ScanRecord


def test_database_save_and_retrieve():
    record_id = save_scan_record(
        tool_type="PORT_SCANNER",
        target="127.0.0.1",
        summary="Test DB persistence",
        details={"open_count": 0},
        status="COMPLETED",
        risk_level="LOW",
    )
    assert isinstance(record_id, int)
    rec = get_scan_record_by_id(record_id)
    assert rec is not None
    assert rec["target"] == "127.0.0.1"
    history = get_scan_history(limit=10)
    assert any(item["id"] == record_id for item in history)


def test_scan_record_model():
    model = ScanRecord(tool_type="FILE_HASHER", target="sample.txt", summary="Hashed")
    assert model.status == "COMPLETED"
    assert model.risk_level == "INFO"
