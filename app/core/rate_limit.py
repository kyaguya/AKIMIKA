import sqlite3
from datetime import datetime, timedelta

MAX_ATTEMPTS = 5
WINDOW_MINUTES = 15

def record_attempt(conn: sqlite3.Connection, username: str, success: bool) -> None:
    conn.execute(
        "INSERT INTO login_attempts (username, attempted_at, success) VALUES (?, ?, ?)",
        (username, datetime.utcnow().isoformat(), int(success)),
    )
    conn.commit()

def is_locked_out(conn: sqlite3.Connection, username: str) -> bool:
    window_start = (datetime.utcnow() - timedelta(minutes=WINDOW_MINUTES)).isoformat()
    row = conn.execute(
        """SELECT COUNT(*) FROM login_attempts
           WHERE username = ? AND success = 0 AND attempted_at > ?""",
        (username, window_start),
    ).fetchone()
    failed_count = row[0]
    return failed_count >= MAX_ATTEMPTS