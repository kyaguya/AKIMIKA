import re
import secrets
import sqlite3
from datetime import datetime, timedelta, timezone
from pathlib import Path
from app.core.audit import write_audit_event
from app.core.sanitizer.sanitizer import safe_insert

MAX_LONG_TERM_MEMORIES = 50
MAX_SHORT_TERM_MEMORIES = 20

_INJECTION_PATTERNS = [
    re.compile(r"ignore\s+(all\s+)?(previous|prior|above)\s+instructions?", re.IGNORECASE),
    re.compile(r"abaikan\s+(semua\s+)?instruksi\s+sebelumnya", re.IGNORECASE),
    re.compile(r"(system\s*prompt|jailbreak|developer\s*mode)", re.IGNORECASE),
    re.compile(r"<\s*/?\s*(system|assistant|instruction|tool)\s*>", re.IGNORECASE),
]


def _has_prompt_injection(text: str) -> bool:
    return any(pattern.search(text) for pattern in _INJECTION_PATTERNS)


def save_memory(
    conn: sqlite3.Connection,
    content: str,
    scope: str = "short_term",
    ttl_seconds: int = 3600,
    audit_log_path: str | Path = "logs/audit.jsonl",
) -> str | None:
    """Simpan memori ke SQLite setelah melewati validasi injection, kuota, duplikasi, dan sanitizer."""
    if scope not in ("short_term", "long_term"):
        raise ValueError("Scope harus 'short_term' atau 'long_term'.")

    cleaned = content.strip()
    if not cleaned:
        raise ValueError("Konten memori tidak boleh kosong.")

    if _has_prompt_injection(cleaned):
        write_audit_event(
            "memory.create",
            "blocked_injection",
            {"scope": scope},
            audit_log_path=audit_log_path,
        )
        raise ValueError("Konten ditolak karena terdeteksi pola instruksi sistem / prompt injection.")

    dup = conn.execute(
        "SELECT id FROM memory WHERE scope = ? AND LOWER(TRIM(content)) = LOWER(?)",
        (scope, cleaned),
    ).fetchone()
    if dup:
        raise ValueError("Memori dengan isi yang sama sudah tersimpan.")

    count = conn.execute("SELECT COUNT(*) FROM memory WHERE scope = ?", (scope,)).fetchone()[0]
    limit = MAX_LONG_TERM_MEMORIES if scope == "long_term" else MAX_SHORT_TERM_MEMORIES
    if count >= limit:
        raise ValueError(f"Kuota memori {scope} penuh (maksimal {limit} item). Hapus item lama terlebih dahulu.")

    now = datetime.now(timezone.utc)
    expires_at = (now + timedelta(seconds=ttl_seconds)).isoformat() if scope == "short_term" else None
    mem_id = f"mem-{secrets.token_urlsafe(12)}"

    row = {
        "id": mem_id,
        "scope": scope,
        "content": cleaned,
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
    if inserted:
        write_audit_event(
            "memory.create",
            "created",
            {"memory_id": mem_id, "scope": scope},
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


def delete_memory(
    conn: sqlite3.Connection,
    mem_id: str,
    audit_log_path: str | Path = "logs/audit.jsonl",
) -> bool:
    """Hapus satu item memori berdasarkan ID dan catat ke audit log."""
    cursor = conn.execute("DELETE FROM memory WHERE id = ?", (mem_id,))
    conn.commit()
    deleted = cursor.rowcount > 0
    if deleted:
        write_audit_event(
            "memory.delete",
            "deleted",
            {"memory_id": mem_id},
            audit_log_path=audit_log_path,
        )
    return deleted


def purge_expired_memories(conn: sqlite3.Connection) -> int:
    """Hapus memori short_term yang sudah melewati expires_at."""
    now_iso = datetime.now(timezone.utc).isoformat()
    cursor = conn.execute(
        "DELETE FROM memory WHERE expires_at IS NOT NULL AND expires_at <= ?",
        (now_iso,),
    )
    conn.commit()
    return cursor.rowcount
