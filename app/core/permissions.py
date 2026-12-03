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
    user_id: str = "default_user",
    session_id: str = "default_session",
) -> str:
    """Buat tiket persetujuan berstatus 'pending' yang terikat pada user dan session."""
    approval_id = secrets.token_urlsafe(24)
    fingerprint = compute_fingerprint(action, params)
    now = datetime.now(timezone.utc)
    expires_at = (now + timedelta(seconds=ttl_seconds)).isoformat()

    conn.execute(
        """INSERT INTO approvals (id, user_id, session_id, action, target_fingerprint, status, created_at, expires_at)
           VALUES (?, ?, ?, ?, ?, 'pending', ?, ?)""",
        (approval_id, str(user_id), str(session_id), action, fingerprint, now.isoformat(), expires_at),
    )
    conn.commit()
    return approval_id


def consume_approval(
    conn: sqlite3.Connection,
    approval_id: str,
    action: str,
    params: dict,
    user_id: str = "default_user",
    session_id: str = "default_session",
) -> bool:
    """Konsumsi tiket secara atomik dengan validasi session binding & parameter integrity."""
    fingerprint = compute_fingerprint(action, params)
    now_iso = datetime.now(timezone.utc).isoformat()

    cursor = conn.execute(
        """UPDATE approvals
           SET status = 'consumed', consumed_at = ?
           WHERE id = ?
             AND user_id = ?
             AND session_id = ?
             AND action = ?
             AND target_fingerprint = ?
             AND status = 'pending'
             AND expires_at > ?""",
        (now_iso, approval_id, str(user_id), str(session_id), action, fingerprint, now_iso),
    )
    conn.commit()
    return cursor.rowcount == 1

def reject_approval(
    conn: sqlite3.Connection,
    approval_id: str,
    user_id: str = "default_user",
    session_id: str = "default_session",
) -> bool:
    """Tolak atau cabut tiket berstatus 'pending' secara atomik milik sesi aktif."""
    now_iso = datetime.now(timezone.utc).isoformat()
    cursor = conn.execute(
        """UPDATE approvals
           SET status = 'rejected', consumed_at = ?
           WHERE id = ?
             AND user_id = ?
             AND session_id = ?
             AND status = 'pending'""",
        (now_iso, approval_id, str(user_id), str(session_id)),
    )
    conn.commit()
    return cursor.rowcount == 1