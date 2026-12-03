import hashlib
import json
import sqlite3
from datetime import datetime, timezone


def init_approvals_table(conn: sqlite3.Connection):
    """Membuat tabel approvals dengan binding yang aman (N-014)."""
    conn.execute("""
        CREATE TABLE IF NOT EXISTS approvals (
            approval_id TEXT PRIMARY KEY,
            user_id TEXT NOT NULL,
            session_id TEXT NOT NULL,
            action TEXT NOT NULL,
            target TEXT NOT NULL,
            parameters_fingerprint TEXT NOT NULL,
            created_at TEXT NOT NULL,
            expires_at TEXT NOT NULL,
            status TEXT NOT NULL,
            consumed_at TEXT
        )
    """)
    conn.commit()


def compute_parameters_fingerprint(parameters: dict) -> str:
    """Menghasilkan hash SHA-256 yang konsisten dari parameter alat."""
    serialized = json.dumps(parameters, sort_keys=True, default=str)
    return hashlib.sha256(serialized.encode("utf-8")).hexdigest()


def consume_approval(
    conn: sqlite3.Connection,
    approval_id: str,
    user_id: str,
    session_id: str,
    action: str,
    target: str,
    parameters: dict,
) -> bool:
    """
    Memvalidasi dan mengonsumsi tiket persetujuan secara atomik dan terikat (N-014).
    Memastikan atomicity, authenticity, session binding, dan parameter integrity.
    """
    now_iso = datetime.now(timezone.utc).isoformat()
    current_fingerprint = compute_parameters_fingerprint(parameters)

    cursor = conn.cursor()
    try:
        # Gunakan transaksi (BEGIN IMMEDIATE) untuk memastikan atomicity
        cursor.execute("BEGIN IMMEDIATE")

        # Ambil tiket berdasarkan approval_id dan pastikan statusnya masih pending
        row = cursor.execute(
            """
            SELECT user_id, session_id, action, target, parameters_fingerprint, expires_at, status
            FROM approvals
            WHERE approval_id = ?
            """,
            (approval_id,),
        ).fetchone()

        if not row:
            conn.rollback()
            return False

        db_user_id, db_session_id, db_action, db_target, db_fingerprint, expires_at, status = row

        # 1. Validasi Status & Kedaluwarsa
        if status != "pending" or expires_at <= now_iso:
            conn.rollback()
            return False

        # 2. Validasi Binding (User, Session, Action, Target, Parameter Fingerprint)
        if (
            db_user_id != user_id
            or db_session_id != session_id
            or db_action != action
            or db_target != target
            or db_fingerprint != current_fingerprint
        ):
            conn.rollback()
            return False

        # 3. Konsumsi tiket secara atomik (Ubah status menjadi 'consumed')
        cursor.execute(
            """
            UPDATE approvals
            SET status = 'consumed', consumed_at = ?
            WHERE approval_id = ? AND status = 'pending'
            """,
            (now_iso, approval_id),
        )

        if cursor.rowcount != 1:
            # Jika gagal memperbarui (misal keduluan thread lain), batalkan
            conn.rollback()
            return False

        conn.commit()
        return True

    except Exception:
        conn.rollback()
        raise