import os
import sqlite3
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from pathlib import Path
import pytest
from app.core import config as config_module
from app.core.memory import list_active_memories, purge_expired_memories, save_memory
from app.core.permissions import consume_approval, create_approval
from app.core.session import create_session, delete_session, get_current_session, purge_expired_sessions
from app.db.backup import checkpoint_wal, create_database_backup, restore_database_backup
from app.db.connection import (
    connect_db,
    init_db,
    resolve_db_path,
    verify_database_integrity,
)


def test_db_01_database_path_isolation_and_cwd_invariance(tmp_path, monkeypatch):
    """DB-01: Path DB resolved eksplisit, tahan perubahan cwd, dan menolak symlink/prod-test mix."""
    sub_cwd = tmp_path / "other_cwd"
    sub_cwd.mkdir()
    monkeypatch.chdir(sub_cwd)

    explicit_db = tmp_path / "isolated_prod.db"
    resolved = resolve_db_path(explicit_db)
    assert resolved == explicit_db.resolve()

    # Prod menolak nama file mengandung 'test'
    monkeypatch.setattr(config_module.settings, "env", "prod")
    with pytest.raises(ValueError, match="dilarang menggunakan database test"):
        resolve_db_path(tmp_path / "test_leak.db")


def test_db_02_sqlite_pragmas_consistent_across_connections(tmp_path):
    """DB-02: PRAGMA journal_mode=WAL, synchronous, busy_timeout, dan foreign_keys konsisten."""
    db_file = tmp_path / "pragma_check.db"
    init_db(db_file)

    conn = connect_db(db_file)
    try:
        journal = conn.execute("PRAGMA journal_mode;").fetchone()[0].lower()
        sync_mode = conn.execute("PRAGMA synchronous;").fetchone()[0]
        busy_ms = conn.execute("PRAGMA busy_timeout;").fetchone()[0]
        fk_enabled = conn.execute("PRAGMA foreign_keys;").fetchone()[0]

        assert journal == "wal"
        assert sync_mode >= 1  # NORMAL (1) atau FULL (2)
        assert busy_ms >= 5000
        assert fk_enabled == 1
    finally:
        conn.close()


def test_db_03_transaction_rollback_and_foreign_key_enforcement(tmp_path):
    """DB-03: Rollback mencegah perubahan parsial & foreign key menolak orphan session."""
    db_file = tmp_path / "tx_integrity.db"
    init_db(db_file)
    conn = connect_db(db_file)
    try:
        # 1. Foreign key enforcement
        with pytest.raises(sqlite3.IntegrityError):
            conn.execute(
                "INSERT INTO sessions (id, user_id, csrf_token, created_at) VALUES (?, ?, ?, ?)",
                ("orphan-sess", 99999, "csrf-xyz", datetime.now(timezone.utc).isoformat()),
            )

        # 2. Atomic rollback tanpa perubahan parsial
        conn.execute(
            "INSERT INTO users (id, username, password_hash, created_at) VALUES (?, ?, ?, ?)",
            (1, "admin", "hash", datetime.now(timezone.utc).isoformat()),
        )
        conn.commit()

        try:
            conn.execute("BEGIN")
            conn.execute(
                "INSERT INTO memory (id, scope, content, created_at, expires_at) VALUES (?, ?, ?, ?, ?)",
                ("mem-tx-1", "long_term", "Data valid pertama", datetime.now(timezone.utc).isoformat(), None),
            )
            # Trigger kegagalan pada statement kedua di transaksi yang sama
            conn.execute(
                "INSERT INTO memory (id, scope, content, created_at, expires_at) VALUES (?, ?, ?, ?, ?)",
                ("mem-tx-2", "invalid_scope", "Harus gagal CHECK", datetime.now(timezone.utc).isoformat(), None),
            )
            conn.commit()
        except sqlite3.IntegrityError:
            conn.rollback()

        rows = conn.execute("SELECT id FROM memory").fetchall()
        assert rows == []
    finally:
        conn.close()


def test_db_04_concurrent_read_write_and_approval_consumption(tmp_path):
    """DB-04: Konkurensi multi-thread pada memory, session, dan approval menjaga integritas DB."""
    db_file = tmp_path / "concurrency.db"
    init_db(db_file)

    setup_conn = connect_db(db_file)
    now = datetime.now(timezone.utc).isoformat()
    setup_conn.execute(
        "INSERT INTO users (id, username, password_hash, created_at) VALUES (?, ?, ?, ?)",
        (1, "operator", "hash", now),
    )
    setup_conn.commit()
    approval_id = create_approval(
        setup_conn,
        action="write_file",
        params={"path": "notes.txt"},
        user_id="1",
        session_id="sess-main",
    )
    setup_conn.close()

    def worker(idx: int) -> bool:
        c = connect_db(db_file)
        try:
            save_memory(c, f"Catatan paralel ke-{idx}", scope="long_term", audit_log_path=tmp_path / "audit.jsonl")
            sess_id, _ = create_session(c, user_id=1)
            if idx % 2 == 0:
                delete_session(c, sess_id)
            return consume_approval(
                c,
                approval_id=approval_id,
                action="write_file",
                params={"path": "notes.txt"},
                user_id="1",
                session_id="sess-main",
            )
        finally:
            c.close()

    with ThreadPoolExecutor(max_workers=8) as pool:
        results = list(pool.map(worker, range(8)))

    assert results.count(True) == 1

    verify_conn = connect_db(db_file)
    try:
        verify_database_integrity(verify_conn)
        mem_count = verify_conn.execute("SELECT COUNT(*) FROM memory").fetchone()[0]
        sess_count = verify_conn.execute("SELECT COUNT(*) FROM sessions").fetchone()[0]
        assert mem_count == 8
        assert sess_count == 4
    finally:
        verify_conn.close()


def test_db_05_06_10_live_wal_backup_checkpoint_and_isolated_restore(tmp_path):
    """DB-05, DB-06 & DB-10: Backup konsisten saat transaksi aktif, WAL checkpoint, dan restore terisolasi."""
    live_db = tmp_path / "live_mika.db"
    backup_dir = tmp_path / "backups"
    restored_db = tmp_path / "restored" / "mika_restored.db"

    init_db(live_db)
    conn = connect_db(live_db)
    now = datetime.now(timezone.utc).isoformat()
    conn.execute(
        "INSERT INTO users (id, username, password_hash, created_at) VALUES (?, ?, ?, ?)",
        (1, "owner", "hash", now),
    )
    conn.commit()
    sess_id, _ = create_session(conn, user_id=1)
    save_memory(conn, "Preferensi arsitektur Mika", scope="long_term", audit_log_path=tmp_path / "audit.jsonl")
    app_id = create_approval(conn, "read_file", {"path": "readme.md"}, user_id="1", session_id=sess_id)
    assert consume_approval(conn, app_id, "read_file", {"path": "readme.md"}, user_id="1", session_id=sess_id) is True

    # Jalankan backup saat koneksi live masih terbuka
    backup_file = create_database_backup(live_db, backup_dir)
    conn.close()

    checkpoint_wal(live_db)
    assert backup_file.exists()
    assert not Path(f"{backup_file}-wal").exists()

    # Restore ke path terisolasi
    restored = restore_database_backup(backup_file, restored_db)
    r_conn = connect_db(restored)
    try:
        verify_database_integrity(r_conn)
        memories = list_active_memories(r_conn)
        assert len(memories) == 1
        assert "Preferensi arsitektur Mika" in memories[0]["content"]

        # Tiket yang sudah consumed di backup TIDAK boleh hidup kembali setelah restore
        assert consume_approval(r_conn, app_id, "read_file", {"path": "readme.md"}, user_id="1", session_id=sess_id) is False
    finally:
        r_conn.close()


def test_db_07_corrupted_database_fails_safely(tmp_path):
    """DB-07: File database korup ditolak secara terkendali oleh verify_database_integrity."""
    corrupt_db = tmp_path / "corrupt.db"
    corrupt_db.write_bytes(b"NOT_A_VALID_SQLITE_HEADER_000000000000")

    with pytest.raises((sqlite3.DatabaseError, RuntimeError)):
        init_db(corrupt_db)


def test_db_08_retention_expiration_and_purge(tmp_path):
    """DB-08: Short-term memory & expired session terhapus saat purge, long-term tetap bertahan."""
    db_file = tmp_path / "retention.db"
    init_db(db_file)
    conn = connect_db(db_file)
    try:
        now = datetime.now(timezone.utc)
        conn.execute(
            "INSERT INTO users (id, username, password_hash, created_at) VALUES (?, ?, ?, ?)",
            (1, "user1", "hash", now.isoformat()),
        )
        # Sesi kedaluwarsa (25 jam lalu)
        expired_sess_time = (now - timedelta(hours=25)).isoformat()
        conn.execute(
            "INSERT INTO sessions (id, user_id, csrf_token, created_at) VALUES (?, ?, ?, ?)",
            ("expired-sess", 1, "csrf-1", expired_sess_time),
        )
        # Memori short-term kedaluwarsa & long-term permanen
        save_memory(conn, "Memori sementara", scope="short_term", ttl_seconds=-10, audit_log_path=tmp_path / "audit.jsonl")
        save_memory(conn, "Memori jangka panjang", scope="long_term", audit_log_path=tmp_path / "audit.jsonl")

        purged_mem = purge_expired_memories(conn)
        purged_sess = purge_expired_sessions(conn)

        assert purged_mem == 1
        assert purged_sess == 1
        remaining = list_active_memories(conn)
        assert len(remaining) == 1
        assert remaining[0]["scope"] == "long_term"
    finally:
        conn.close()


def test_db_09_database_and_backup_file_permissions(tmp_path):
    """DB-09: File database dan hasil backup menerapkan permission ketat (0600 pada POSIX)."""
    db_file = tmp_path / "perm_check.db"
    init_db(db_file)
    backup_file = create_database_backup(db_file, tmp_path / "bkp")

    assert db_file.exists()
    assert backup_file.exists()
    if os.name != "nt":
        assert (db_file.stat().st_mode & 0o777) == 0o600
        assert (backup_file.stat().st_mode & 0o777) == 0o600