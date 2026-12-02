import secrets
import sqlite3
from datetime import datetime, timezone
from fastapi import Cookie, Depends, Header, HTTPException
from app.core.csrf import generate_csrf_token, validate_csrf_token
from app.db.connection import get_db


def create_session(conn: sqlite3.Connection, user_id: int) -> tuple[str, str]:
    """Buat session_id dan csrf_token baru di database."""
    session_id = secrets.token_urlsafe(32)
    csrf_token = generate_csrf_token()
    now = datetime.now(timezone.utc).isoformat()
    conn.execute(
        "INSERT INTO sessions (id, user_id, csrf_token, created_at) VALUES (?, ?, ?, ?)",
        (session_id, user_id, csrf_token, now),
    )
    conn.commit()
    return session_id, csrf_token


def delete_session(conn: sqlite3.Connection, session_id: str) -> None:
    """Hapus sesi dari database (saat logout)."""
    conn.execute("DELETE FROM sessions WHERE id = ?", (session_id,))
    conn.commit()


def get_current_session(
    session_id: str | None = Cookie(default=None),
    conn: sqlite3.Connection = Depends(get_db),
) -> sqlite3.Row:
    """Dependency untuk memvalidasi apakah user sedang login."""
    if not session_id:
        raise HTTPException(status_code=401, detail="Belum login.")

    row = conn.execute(
        "SELECT id, user_id, csrf_token FROM sessions WHERE id = ?",
        (session_id,),
    ).fetchone()

    if row is None:
        raise HTTPException(status_code=401, detail="Sesi tidak valid atau sudah berakhir.")
    return row


def require_csrf(
    x_csrf_token: str | None = Header(default=None),
    session: sqlite3.Row = Depends(get_current_session),
) -> sqlite3.Row:
    """Dependency wajib untuk endpoint yang mengubah data (POST/PUT/DELETE)."""
    if not x_csrf_token or not validate_csrf_token(x_csrf_token, session["csrf_token"]):
        raise HTTPException(status_code=403, detail="CSRF token tidak valid.")
    return session