import sqlite3
from unittest.mock import patch
from app.core.sanitizer.sanitizer import safe_insert, scan_text
from app.db.connection import init_db


def test_benign_text_passes_and_inserts(tmp_path):
    db_path = tmp_path / "test_clean.db"
    log_path = tmp_path / "audit.jsonl"
    init_db(db_path)

    with sqlite3.connect(db_path) as conn:
        ok = safe_insert(
            conn,
            "memory",
            {
                "id": "mem-1",
                "scope": "short_term",
                "content": "Hari ini belajar FastAPI dan SQLite.",
                "created_at": "2026-01-01T00:00:00Z",
                "expires_at": None,
            },
            text_fields=["content"],
            audit_log_path=log_path,
        )
        assert ok is True
        count = conn.execute("SELECT COUNT(*) FROM memory").fetchone()[0]
        assert count == 1
        assert not log_path.exists()


def test_secret_blocked_and_never_leaks_to_db_or_log(tmp_path):
    db_path = tmp_path / "test_dirty.db"
    log_path = tmp_path / "audit.jsonl"
    init_db(db_path)

    fake_secret = "AKIAIOSFODNN7EXAMPLE"
    with sqlite3.connect(db_path) as conn:
        ok = safe_insert(
            conn,
            "memory",
            {
                "id": "mem-2",
                "scope": "long_term",
                "content": f"Kunci cadangan saya adalah {fake_secret}",
                "created_at": "2026-01-01T00:00:00Z",
                "expires_at": None,
            },
            text_fields=["content"],
            audit_log_path=log_path,
        )
        assert ok is False
        # Pastikan TIDAK ADA baris yang masuk ke DB
        count = conn.execute("SELECT COUNT(*) FROM memory").fetchone()[0]
        assert count == 0

    # Pastikan audit log mencatat event tapi TIDAK membocorkan teks asli
    assert log_path.exists()
    log_content = log_path.read_text(encoding="utf-8")
    assert "pattern_match:aws_access_key" in log_content
    assert fake_secret not in log_content


def test_high_entropy_random_string_blocked():
    random_token = "xK9#mP2$vL8@qR5!wZ7&nB4^tY1*"
    result = scan_text(random_token)
    assert result.is_clean is False
    assert "high_entropy" in result.reasons


def test_fail_closed_on_internal_error():
    with patch("app.core.sanitizer.sanitizer.shannon_entropy", side_effect=RuntimeError("boom")):
        result = scan_text("x" * 20)
        assert result.is_clean is False
        assert "internal_error" in result.reasons