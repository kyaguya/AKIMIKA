import io
import json
import sqlite3
import urllib.error
import urllib.request
from pathlib import Path
import pytest
from fastapi.testclient import TestClient
from app.core.audit import write_audit_event
from app.core.llm import chat_completion
from app.core.permissions import consume_approval, create_approval
from app.db.connection import get_db, init_db
from app.main import create_app


# ============================================================
# FAIL-01 s.d. FAIL-04 — DATABASE LOCK, FAILURE & ROLLBACK
# ============================================================

def test_fail_01_sqlite_database_locked_prevents_partial_mutation(isolated_env: dict[str, Path]):
    """FAIL-01: Ketika SQLite dikunci transaksi eksklusif lain, operasi tulis gagal bersih tanpa korupsi."""
    db_path = isolated_env["db_path"]

    # Koneksi 1 memegang EXCLUSIVE lock pada database
    locker = sqlite3.connect(db_path)
    locker.execute("BEGIN EXCLUSIVE")

    try:
        # Koneksi 2 dengan timeout sangat singkat (0.05s) mencoba mengonsumsi tiket
        contender = sqlite3.connect(db_path, timeout=0.05)
        with pytest.raises(sqlite3.OperationalError, match="locked"):
            create_approval(
                conn=contender,
                action="read_file",
                params={"path": "notes.txt"},
            )
        contender.close()
    finally:
        locker.rollback()
        locker.close()

    # Setelah lock dilepas, database tetap konsisten dan dapat diakses normal
    with sqlite3.connect(db_path) as verify_conn:
        count = verify_conn.execute("SELECT COUNT(*) FROM approvals").fetchone()[0]
    assert count == 0


def test_fail_02_and_03_db_connection_error_and_transaction_rollback(isolated_env: dict[str, Path]):
    """FAIL-02 & FAIL-03: Koneksi gagal ke path invalid dan rollback otomatis saat transaksi gagal."""
    # FAIL-02: Direktori induk tidak valid / tidak bisa dibuka sebagai file DB
    invalid_db_path = isolated_env["workspace_path"] / "non_existent_dir" / "nested" / "broken.db"
    with pytest.raises(sqlite3.OperationalError):
        sqlite3.connect(invalid_db_path)

    # FAIL-03: Transaksi gagal di tengah jalan wajib melakukan rollback penuh
    db_path = isolated_env["db_path"]
    conn = sqlite3.connect(db_path)
    try:
        conn.execute("BEGIN")
        conn.execute(
            "INSERT INTO memory (id, scope, content, created_at) VALUES (?, ?, ?, ?)",
            ("mem-rollback-1", "long_term", "Data sementara sebelum gagal", "2026-01-01T00:00:00Z"),
        )
        # Paksa error constraint (duplikat primary key) di tengah transaksi
        with pytest.raises(sqlite3.IntegrityError):
            conn.execute(
                "INSERT INTO memory (id, scope, content, created_at) VALUES (?, ?, ?, ?)",
                ("mem-rollback-1", "long_term", "Duplikat ID", "2026-01-01T00:00:00Z"),
            )
        conn.rollback()
    finally:
        conn.close()

    with sqlite3.connect(db_path) as check_conn:
        rows = check_conn.execute("SELECT * FROM memory WHERE id = 'mem-rollback-1'").fetchall()
    assert rows == []


def test_fail_04_corrupted_or_invalid_schema_database(tmp_path: Path):
    """FAIL-04: Database dengan file korup atau skema hilang terdeteksi dan ditolak dengan jelas."""
    corrupt_db = tmp_path / "corrupt.db"
    corrupt_db.write_bytes(b"THIS_IS_NOT_A_VALID_SQLITE_HEADER_0000")

    with pytest.raises(sqlite3.DatabaseError):
        init_db(corrupt_db)

    # Database kosong tanpa tabel (schema tidak valid) -> query ditolak OperationalError
    empty_db = tmp_path / "empty_uninitialized.db"
    with sqlite3.connect(empty_db) as conn:
        with pytest.raises(sqlite3.OperationalError, match="no such table"):
            consume_approval(conn, approval_id="any", action="read_file", params={"path": "a.txt"})


# ============================================================
# FAIL-05 s.d. FAIL-07 — FILESYSTEM & LLM FAILURE ISOLATION
# ============================================================

def test_fail_05_06_07_filesystem_and_llm_failures_leave_state_intact(
    client: TestClient,
    isolated_env: dict[str, Path],
    monkeypatch: pytest.MonkeyPatch,
):
    """FAIL-05..07: File hilang, LLM timeout/connection error/JSON invalid tidak merusak sesi & memori."""
    client.post("/api/v1/setup", json={"username": "owner_mika", "password": "StrongPassword123!"})
    login = client.post("/api/v1/login", json={"username": "owner_mika", "password": "StrongPassword123!"})
    headers = {"X-CSRF-Token": login.json()["csrf_token"]}

    # Simpan satu memori bersih sebagai baseline
    mem_res = client.post(
        "/api/v1/memory",
        json={"content": "Baseline memori aman.", "scope": "long_term"},
        headers=headers,
    )
    assert mem_res.status_code == 201

    # FAIL-05: Eksekusi read_file pada file yang tidak ada -> HTTP 400 terkendali
    req = client.post(
        "/api/v1/approvals",
        json={"action": "read_file", "params": {"path": "missing_file.txt"}},
        headers=headers,
    )
    exec_res = client.post(
        f"/api/v1/approvals/{req.json()['approval_id']}/execute",
        json={"action": "read_file", "params": {"path": "missing_file.txt"}},
        headers=headers,
    )
    assert exec_res.status_code == 400

    # FAIL-06 & FAIL-07: Simulasikan kegagalan LLM langsung pada lapisan transport
    def broken_llm_transport(req_obj, timeout=60):
        raise urllib.error.URLError("Simulated network outage")

    monkeypatch.setattr(urllib.request, "urlopen", broken_llm_transport)
    with pytest.raises(RuntimeError):
        chat_completion([{"role": "user", "content": "Halo"}], provider="local")

    # Sesi & memori baseline harus tetap aktif dan utuh setelah kegagalan terjadi
    assert client.get("/api/v1/me").status_code == 200
    items = client.get("/api/v1/memory").json()["items"]
    assert len(items) == 1
    assert items[0]["content"] == "Baseline memori aman."


# ============================================================
# AUDIT LOG CRASH CONSISTENCY & WRITE FAILURE
# ============================================================

def test_audit_log_crash_consistency_and_io_failure(isolated_env: dict[str, Path], monkeypatch: pytest.MonkeyPatch):
    """Simulasi crash saat penulisan audit log: record valid tetap terbaca JSONL, error I/O tidak ditelan."""
    audit_path = isolated_env["audit_log_path"]

    # Tulis 2 event valid (termasuk pengujian redaksi secret)
    write_audit_event("approval.request", "pending", {"approval_id": "app-1"}, log_path=audit_path)
    write_audit_event(
        "approval.execute",
        "executed",
        {"token": "api_key=TEST_ONLY_SECRET_KEY_1234567890"},
        log_path=audit_path,
    )

    # Simulasikan baris terpotong akibat crash mendadak sebelum newline selesai ditulis
    with audit_path.open("a", encoding="utf-8") as f:
        f.write('{"timestamp": "2026-12-03T16:00:00Z", "event": "partial_crash_entry"')

    lines = audit_path.read_text(encoding="utf-8").splitlines()
    valid_records = []
    corrupted_count = 0
    for line in lines:
        try:
            valid_records.append(json.loads(line))
        except json.JSONDecodeError:
            corrupted_count += 1

    assert len(valid_records) == 2
    assert corrupted_count == 1
    assert "TEST_ONLY_SECRET_KEY_1234567890" not in json.dumps(valid_records)
    assert valid_records[1]["details"]["token"] == "[REDACTED_SECRET]"

    # Jika penulisan log gagal (misal disk penuh / OSError), exception harus naik (tidak dilaporkan sukses)
    def failing_open(*args, **kwargs):
        raise OSError("Disk full during audit write")

    monkeypatch.setattr(Path, "open", failing_open)
    with pytest.raises(OSError, match="Disk full"):
        write_audit_event("approval.execute", "executed", {"approval_id": "app-2"}, log_path=audit_path)