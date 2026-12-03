import sqlite3
from datetime import datetime, timedelta, timezone
from pathlib import Path
from fastapi.testclient import TestClient
from app.core.session import SESSION_TTL_SECONDS, purge_expired_sessions


def test_session_expiration_ttl_tampering_and_purge(client: TestClient, isolated_env: dict[str, Path]):
    """SES-05, SES-06, SES-09: Sesi kedaluwarsa ditolak, query ttl_seconds diabaikan, dan purge berfungsi."""
    client.post("/api/v1/setup", json={"username": "owner_mika", "password": "StrongPassword123!"})
    login_res = client.post("/api/v1/login", json={"username": "owner_mika", "password": "StrongPassword123!"})
    assert login_res.status_code == 200
    sid = client.cookies.get("session_id")

    expired_time = (datetime.now(timezone.utc) - timedelta(seconds=SESSION_TTL_SECONDS + 60)).isoformat()
    with sqlite3.connect(isolated_env["db_path"]) as conn:
        conn.execute("UPDATE sessions SET created_at = ? WHERE id = ?", (expired_time, sid))
        conn.commit()

    # SES-06 & SES-05: Manipulasi ttl_seconds di query tidak memperpanjang TTL; tetap ditolak 401
    assert client.get("/api/v1/me?ttl_seconds=999999").status_code == 401

    # SES-09: Purge membersihkan sesi yang telah kedaluwarsa
    with sqlite3.connect(isolated_env["db_path"]) as conn:
        conn.execute(
            "INSERT INTO sessions (id, user_id, csrf_token, created_at) VALUES (?, ?, ?, ?)",
            ("expired-sid-999", 1, "csrf-999", expired_time),
        )
        conn.commit()
        assert purge_expired_sessions(conn) >= 1