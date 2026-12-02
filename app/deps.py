import sqlite3
from fastapi import Depends, HTTPException
from app.core.permissions import consume_approval
from app.db.connection import get_db


def require_approval(
    approval_id: str,
    action: str,
    params: dict,
    conn: sqlite3.Connection = Depends(get_db),
) -> bool:
    """Dependency/helper untuk memverifikasi tiket persetujuan sekali pakai sebelum aksi dijalankan."""
    if not consume_approval(conn, approval_id, action, params):
        raise HTTPException(
            status_code=403,
            detail="Tiket persetujuan tidak valid, kedaluwarsa, atau sudah digunakan.",
        )
    return True