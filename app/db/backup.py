import os
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from app.db.connection import (
    connect_db,
    harden_db_file_permissions,
    resolve_db_path,
    verify_database_integrity,
)


def checkpoint_wal(db_path: str | Path) -> tuple[int, int, int]:
    """Jalankan WAL checkpoint agar transaksi terbaru tersinkron ke file utama."""
    resolved = resolve_db_path(db_path)
    conn = connect_db(resolved)
    try:
        row = conn.execute("PRAGMA wal_checkpoint(TRUNCATE);").fetchone()
        return (int(row[0]), int(row[1]), int(row[2])) if row else (0, 0, 0)
    finally:
        conn.close()


def create_database_backup(
    source_db_path: str | Path,
    backup_dir: str | Path,
    *,
    filename: str | None = None,
) -> Path:
    """
    Buat backup konsisten menggunakan SQLite Online Backup API (aman saat WAL aktif)
    lalu verifikasi integritas hasil backup.
    """
    src_path = resolve_db_path(source_db_path)
    if not src_path.exists():
        raise FileNotFoundError(f"Database sumber tidak ditemukan: {src_path}")

    dest_dir = Path(backup_dir).resolve()
    if dest_dir.is_symlink():
        raise ValueError(f"Direktori backup tidak boleh berupa symlink: {dest_dir}")
    dest_dir.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(dest_dir, 0o700)
    except OSError:
        pass

    backup_name = filename or f"mika-backup-{datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')}.db"
    dest_path = (dest_dir / backup_name).resolve()
    if dest_path == src_path:
        raise ValueError("Target backup tidak boleh menimpa database aktif secara langsung.")
    if dest_path.exists() and dest_path.is_symlink():
        raise ValueError(f"Target backup tidak boleh berupa symlink: {dest_path}")

    src_conn = connect_db(src_path)
    dst_conn = connect_db(dest_path)
    try:
        src_conn.backup(dst_conn)
        dst_conn.commit()
        verify_database_integrity(dst_conn)
    except Exception:
        dst_conn.close()
        if dest_path.exists():
            dest_path.unlink(missing_ok=True)
        raise
    else:
        dst_conn.close()
    finally:
        src_conn.close()

    harden_db_file_permissions(dest_path)
    return dest_path


def restore_database_backup(
    backup_file_path: str | Path,
    target_db_path: str | Path,
    *,
    overwrite: bool = False,
) -> Path:
    """Pulihkan database dari file backup ke lokasi target dan verifikasi seluruh schema & FK."""
    backup_path = resolve_db_path(backup_file_path)
    if not backup_path.exists():
        raise FileNotFoundError(f"File backup tidak ditemukan: {backup_path}")

    target_path = resolve_db_path(target_db_path)
    if target_path == backup_path:
        raise ValueError("Target restore tidak boleh sama dengan file backup.")
    if target_path.exists() and not overwrite:
        raise FileExistsError(f"Target restore sudah ada dan overwrite=False: {target_path}")

    # Validasi backup sebelum menimpa/membuat target
    bkp_conn = connect_db(backup_path)
    try:
        verify_database_integrity(bkp_conn)
    finally:
        bkp_conn.close()

    if target_path.exists() and overwrite:
        for suffix in ("", "-wal", "-shm"):
            Path(f"{target_path}{suffix}").unlink(missing_ok=True)

    src_conn = connect_db(backup_path)
    dst_conn = connect_db(target_path)
    try:
        src_conn.backup(dst_conn)
        dst_conn.commit()
        verify_database_integrity(dst_conn)
    finally:
        dst_conn.close()
        src_conn.close()

    harden_db_file_permissions(target_path)
    return target_path