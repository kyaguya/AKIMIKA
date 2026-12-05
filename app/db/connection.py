import os
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Generator
from app.core.config import settings

PROJECT_ROOT = Path(__file__).resolve().parents[2]
SCHEMA_PATH = Path(__file__).resolve().parent / "schema.sql"
MIGRATIONS_DIR = Path(__file__).resolve().parent / "migrations"
REQUIRED_TABLES = {
    "setup_state",
    "users",
    "sessions",
    "login_attempts",
    "approvals",
    "memory",
    "schema_migrations",
    "conversations",
    "messages", "tasks", "finance_transactions",
    "soc_incidents",
    "soc_locked_channels",
}
DEFAULT_BUSY_TIMEOUT_MS = 5000


def resolve_db_path(db_path: str | Path | None = None, *, base_dir: Path | None = None) -> Path:
    """Resolve path database secara eksplisit dan cegah symlink yang tidak sah."""
    raw = Path(db_path) if db_path is not None else Path(settings.db_path)
    if raw.is_symlink():
        raise ValueError(f"Database path tidak boleh berupa symlink: {raw}")

    if raw.is_absolute():
        resolved = raw
    else:
        anchor = base_dir if base_dir is not None else PROJECT_ROOT
        resolved = (anchor / raw).resolve()

    if resolved.exists() and resolved.is_symlink():
        raise ValueError(f"Target database tidak boleh berupa symlink: {resolved}")

    if settings.env == "prod" and "test" in resolved.name.lower():
        raise ValueError(f"Environment 'prod' dilarang menggunakan database test: {resolved}")

    return resolved


DB_PATH = resolve_db_path()


def harden_db_file_permissions(db_path: Path) -> None:
    """Batasi permission file database dan sidecar WAL/SHM ke pemilik saja."""
    for suffix in ("", "-wal", "-shm"):
        target = Path(f"{db_path}{suffix}")
        if target.exists() and target.is_file():
            try:
                os.chmod(target, 0o600)
            except OSError:
                pass


def configure_connection(conn: sqlite3.Connection) -> sqlite3.Connection:
    """Terapkan konfigurasi PRAGMA standar di seluruh koneksi SQLite Mika."""
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode = WAL;")
    conn.execute("PRAGMA synchronous = NORMAL;")
    conn.execute(f"PRAGMA busy_timeout = {DEFAULT_BUSY_TIMEOUT_MS};")
    conn.execute("PRAGMA foreign_keys = ON;")
    return conn


def connect_db(db_path: str | Path | None = None) -> sqlite3.Connection:
    """Buka koneksi SQLite baru dengan PRAGMA keamanan dan keandalan terpasang."""
    resolved = resolve_db_path(db_path)
    resolved.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(resolved, timeout=DEFAULT_BUSY_TIMEOUT_MS / 1000.0, check_same_thread=False)
    return configure_connection(conn)


def run_migrations(conn: sqlite3.Connection) -> None:
    """Jalankan file migrasi SQL bernomor secara idempoten."""
    conn.execute(
        """CREATE TABLE IF NOT EXISTS schema_migrations (
            version TEXT PRIMARY KEY,
            applied_at TEXT NOT NULL
        );"""
    )
    applied = {
        row[0] for row in conn.execute("SELECT version FROM schema_migrations;").fetchall()
    }
    if not MIGRATIONS_DIR.exists():
        return

    for sql_file in sorted(MIGRATIONS_DIR.glob("*.sql")):
        version = sql_file.stem
        if version in applied:
            continue
        conn.executescript(sql_file.read_text(encoding="utf-8"))
        conn.execute(
            "INSERT INTO schema_migrations (version, applied_at) VALUES (?, ?);",
            (version, datetime.now(timezone.utc).isoformat()),
        )


def verify_database_integrity(conn: sqlite3.Connection) -> None:
    """Verifikasi integritas fisik SQLite, foreign key, dan kelengkapan tabel wajib."""
    integrity_rows = conn.execute("PRAGMA integrity_check;").fetchall()
    messages = [row[0] for row in integrity_rows]
    if messages != ["ok"]:
        raise RuntimeError(f"SQLite integrity_check gagal: {messages}")

    fk_errors = conn.execute("PRAGMA foreign_key_check;").fetchall()
    if fk_errors:
        raise RuntimeError(f"SQLite foreign_key_check menemukan pelanggaran: {len(fk_errors)} baris")

    existing_tables = {
        row[0]
        for row in conn.execute("SELECT name FROM sqlite_master WHERE type = 'table';").fetchall()
    }
    missing = REQUIRED_TABLES - existing_tables
    if missing:
        raise RuntimeError(f"Schema database tidak lengkap, tabel hilang: {sorted(missing)}")


def init_db(db_path: str | Path | None = None) -> Path:
    """Inisialisasi schema, jalankan migrasi, verifikasi integritas, dan amankan permission."""
    resolved = resolve_db_path(db_path)
    schema_sql = SCHEMA_PATH.read_text(encoding="utf-8")
    conn = connect_db(resolved)
    try:
        conn.executescript(schema_sql)
        run_migrations(conn)
        conn.commit()
        verify_database_integrity(conn)
    finally:
        conn.close()
    harden_db_file_permissions(resolved)
    return resolved


def get_db(db_path: str | Path | None = None) -> Generator[sqlite3.Connection, None, None]:
    """Dependency FastAPI untuk menyediakan koneksi database terkonfigurasi per-request."""
    conn = connect_db(db_path)
    try:
        yield conn
    finally:
        conn.close()

