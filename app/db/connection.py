import sqlite3
from pathlib import Path
from typing import Generator

DB_PATH = Path("memory.db")
SCHEMA_PATH = Path(__file__).parent / "schema.sql"


def init_db(db_path: Path = DB_PATH) -> None:
    """Bikin tabel-tabel dari schema.sql jika belum ada dan aktifkan WAL mode."""
    schema_sql = SCHEMA_PATH.read_text(encoding="utf-8")
    with sqlite3.connect(db_path) as conn:
        conn.execute("PRAGMA journal_mode = WAL;")
        conn.execute("PRAGMA foreign_keys = ON;")
        conn.executescript(schema_sql)


def get_db(db_path: Path = DB_PATH) -> Generator[sqlite3.Connection, None, None]:
    """Dependency FastAPI untuk menyediakan koneksi database per-request."""
    conn = sqlite3.connect(db_path, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode = WAL;")
    conn.execute("PRAGMA foreign_keys = ON;")
    try:
        yield conn
    finally:
        conn.close()