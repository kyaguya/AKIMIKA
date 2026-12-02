import secrets
import sqlite3
from datetime import datetime, timedelta, timezone
from pathlib import Path
from app.core.sanitizer.sanitizer import safe_insert


def save_memory(
    conn: sqlite3.Connection,
    content: str,
    scope: str = "short_term",
    ttl_seconds: int = 3600,
    audit_log_path: str | Path = "logs/audit.jsonl",
) -> str | None:
    """Simpan memori ke SQLite setelah melewati fail-closed sanitizer."""
    if scope not in ("short_term", "long_term"):
        raise ValueError("Scope harus 'short_term' atau 'long_term'.")

    now = datetime.now(timezone.utc)
    expires_at = (now + timedelta(seconds=ttl_seconds)).isoformat() if scope == "short_term" else None
    mem_id = f"mem-{secrets.token_urlsafe(12)}"

    row = {
        "id": mem_id,
        "scope": scope,
        "content": content,
        "created_at": now.isoformat(),
        "expires_at": expires_at,
    }

    inserted = safe_insert(
        conn=conn,
        table="memory",
        row=row,
        text_fields=["content"],
        audit_log_path=audit_log_path,
    )
    return mem_id if inserted else None


def list_active_memories(conn: sqlite3.Connection, scope: str | None = None) -> list[dict]:
    """Ambil memori yang masih aktif (belum kedaluwarsa)."""
    now_iso = datetime.now(timezone.utc).isoformat()
    if scope:
        rows = conn.execute(
            """SELECT id, scope, content, created_at, expires_at
               FROM memory
               WHERE scope = ? AND (expires_at IS NULL OR expires_at > ?)
               ORDER BY created_at DESC""",
            (scope, now_iso),
        ).fetchall()
    else:
        rows = conn.execute(
            """SELECT id, scope, content, created_at, expires_at
               FROM memory
               WHERE expires_at IS NULL OR expires_at > ?
               ORDER BY created_at DESC""",
            (now_iso,),
        ).fetchall()

    return [dict(row) for row in rows]


def purge_expired_memories(conn: sqlite3.Connection) -> int:
    """Hapus memori short_term yang sudah melewati expires_at."""
    now_iso = datetime.now(timezone.utc).isoformat()
    cursor = conn.execute(
        "DELETE FROM memory WHERE expires_at IS NOT NULL AND expires_at <= ?",
        (now_iso,),
    )
    conn.commit()
    return cursor.rowcount