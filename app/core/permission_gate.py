import hashlib
import json
import secrets
import sqlite3
from datetime import datetime, timedelta, timezone


def compute_fingerprint(action: str, params: dict) -> str:
    """Buat sidik jari deterministik agar parameter aksi tidak bisa dimanipulasi."""
    canonical = json.dumps({"action": action, "params": params}, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def create_approval(
    conn: sqlite3.Connection,
    action: str,
    params: dict,
    ttl_seconds: int = 300,
) -> str:
    """Buat tiket persetujuan berstatus 'pending' dengan batas waktu kedaluwarsa."""
    approval_id = secrets.token_urlsafe(24)
    fingerprint = compute_fingerprint(action, params)
    now = datetime.now(timezone.utc)
    expires_at = (now + timedelta(seconds=ttl_seconds)).isoformat()

    conn.execute(
        """INSERT INTO approvals (id, action, target_fingerprint, status, created_at, expires_at)
           VALUES (?, ?, ?, 'pending', ?, ?)""",
        (approval_id, action, fingerprint, now.isoformat(), expires_at),
    )
    conn.commit()
    return approval_id


def consume_approval(
    conn: sqlite3.Connection,
    approval_id: str,
    action: str,
    params: dict,
) -> bool:
    """Konsumsi tiket secara atomik. Hanya 1 eksekusi yang boleh berhasil (rowcount == 1)."""
    fingerprint = compute_fingerprint(action, params)
    now_iso = datetime.now(timezone.utc).isoformat()

    cursor = conn.execute(
        """UPDATE approvals
           SET status = 'consumed', consumed_at = ?
           WHERE id = ?
             AND action = ?
             AND target_fingerprint = ?
             AND status = 'pending'
             AND expires_at > ?""",
        (now_iso, approval_id, action, fingerprint, now_iso),
    )
    conn.commit()
    return cursor.rowcount == 1