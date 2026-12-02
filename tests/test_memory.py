import sqlite3
from app.core.memory import list_active_memories, purge_expired_memories, save_memory
from app.db.connection import init_db


def test_memory_save_and_secret_blocking(tmp_path):
    db_path = tmp_path / "mem_test.db"
    log_path = tmp_path / "audit.jsonl"
    init_db(db_path)

    with sqlite3.connect(db_path) as conn:
        conn.row_factory = sqlite3.Row

        # 1. Teks normal tersimpan
        mem_id = save_memory(conn, "User suka kopi hitam tanpa gula.", scope="long_term", audit_log_path=log_path)
        assert mem_id is not None

        # 2. Teks mengandung secret wajib ditolak
        blocked_id = save_memory(
            conn,
            "Token rahasia: AKIAIOSFODNN7EXAMPLE",
            scope="long_term",
            audit_log_path=log_path,
        )
        assert blocked_id is None

        active = list_active_memories(conn)
        assert len(active) == 1
        assert active[0]["id"] == mem_id


def test_short_term_memory_expiration(tmp_path):
    db_path = tmp_path / "mem_ttl.db"
    log_path = tmp_path / "audit.jsonl"
    init_db(db_path)

    with sqlite3.connect(db_path) as conn:
        conn.row_factory = sqlite3.Row

        # Simpan dengan TTL -5 detik (sudah langsung kedaluwarsa)
        save_memory(conn, "Konteks sementara yang sudah basi.", scope="short_term", ttl_seconds=-5, audit_log_path=log_path)
        save_memory(conn, "Konteks sementara yang masih segar.", scope="short_term", ttl_seconds=3600, audit_log_path=log_path)

        active = list_active_memories(conn, scope="short_term")
        assert len(active) == 1
        assert "masih segar" in active[0]["content"]

        deleted_count = purge_expired_memories(conn)
        assert deleted_count == 1