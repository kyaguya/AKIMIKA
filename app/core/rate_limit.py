import sqlite3
from datetime import datetime, timedelta, timezone

MAX_ATTEMPTS = 5
WINDOW_MINUTES = 15


def record_attempt(conn: sqlite3.Connection, username: str, success: bool) -> None:
    now = datetime.now(timezone.utc).isoformat()
    conn.execute(
        "INSERT INTO login_attempts (username, attempted_at, success) VALUES (?, ?, ?)",
        (username, now, int(success)),
    )
    conn.commit()


def is_locked_out(conn: sqlite3.Connection, username: str) -> bool:
    window_start = (datetime.now(timezone.utc) - timedelta(minutes=WINDOW_MINUTES)).isoformat()
    row = conn.execute(
        """SELECT COUNT(*) FROM login_attempts
           WHERE username = ? AND success = 0 AND attempted_at > ?""",
        (username, window_start),
    ).fetchone()
    return row[0] >= MAX_ATTEMPTS

def purge_old_login_attempts(conn: sqlite3.Connection) -> int:
    """Hapus catatan percobaan login yang sudah melewati batas window."""
    window_start = (datetime.now(timezone.utc) - timedelta(minutes=WINDOW_MINUTES)).isoformat()
    cursor = conn.execute(
        "DELETE FROM login_attempts WHERE attempted_at <= ?",
        (window_start,),
    )
    conn.commit()
    return cursor.rowcount