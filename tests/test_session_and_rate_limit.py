import sqlite3
from datetime import datetime, timedelta, timezone
from app.core.rate_limit import is_locked_out, purge_old_login_attempts, record_attempt
from app.core.session import create_session, purge_expired_sessions
from app.db.connection import init_db


def test_purge_expired_sessions(tmp_path):
    db_path = tmp_path / "sess_ttl.db"
    init_db(db_path)

    with sqlite3.connect(db_path) as conn:
        now_iso = datetime.now(timezone.utc).isoformat()
        conn.execute(
            "INSERT INTO users (username, password_hash, created_at) VALUES (?, ?, ?)",
            ("admin", "hash", now_iso),
        )
        sid_active, _ = create_session(conn, user_id=1)
        sid_old, _ = create_session(conn, user_id=1)

        # Mundurkan created_at sesi kedua menjadi 25 jam lalu
        old_time = (datetime.now(timezone.utc) - timedelta(hours=25)).isoformat()
        conn.execute("UPDATE sessions SET created_at = ? WHERE id = ?", (old_time, sid_old))
        conn.commit()

        deleted = purge_expired_sessions(conn, ttl_seconds=86400)
        assert deleted == 1

        remaining = [r[0] for r in conn.execute("SELECT id FROM sessions").fetchall()]
        assert remaining == [sid_active]


def test_login_lockout_and_purge(tmp_path):
    db_path = tmp_path / "rl_db.db"
    init_db(db_path)

    with sqlite3.connect(db_path) as conn:
        assert is_locked_out(conn, "admin") is False

        # 5 kali gagal login -> akun terkunci
        for _ in range(5):
            record_attempt(conn, "admin", success=False)

        assert is_locked_out(conn, "admin") is True

        # Simulasikan waktu berlalu 20 menit -> catatan lama dibersihkan & akun terbuka lagi
        expired_time = (datetime.now(timezone.utc) - timedelta(minutes=20)).isoformat()
        conn.execute("UPDATE login_attempts SET attempted_at = ?", (expired_time,))
        conn.commit()

        assert purge_old_login_attempts(conn) == 5
        assert is_locked_out(conn, "admin") is False