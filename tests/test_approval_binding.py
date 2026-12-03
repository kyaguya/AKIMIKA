import sqlite3
import pytest
from datetime import datetime, timezone
from app.core.permissions import create_approval, consume_approval

@pytest.fixture
def db_conn():
    """Fixture untuk membuat database SQLite in-memory beserta tabel approvals."""
    conn = sqlite3.connect(":memory:")
    conn.execute("""
        CREATE TABLE approvals (
            id TEXT PRIMARY KEY,
            user_id TEXT NOT NULL,
            session_id TEXT NOT NULL,
            action TEXT NOT NULL,
            target_fingerprint TEXT NOT NULL,
            status TEXT NOT NULL,
            created_at TEXT NOT NULL,
            expires_at TEXT NOT NULL,
            consumed_at TEXT
        )
    """)
    yield conn
    conn.close()


def test_t_app_01_successful_approval_consumption(db_conn):
    """Skenario Normal: Tiket dikonsumsi oleh user dan session yang tepat."""
    action = "delete_file"
    params = {"path": "logs/system.log"}
    
    approval_id = create_approval(
        conn=db_conn,
        user_id="user_123",
        session_id="sess_abc",
        action=action,
        params=params,
        ttl_seconds=60
    )
    
    # Konsumsi dengan user dan session yang sama
    success = consume_approval(
        conn=db_conn,
        approval_id=approval_id,
        user_id="user_123",
        session_id="sess_abc",
        action=action,
        params=params
    )
    
    assert success is True


def test_t_app_02_session_binding_mismatch(db_conn):
    """T-APP-01: Tiket dicuri dan dicoba digunakan dari session/user yang berbeda -> Harus Ditolak."""
    action = "delete_file"
    params = {"path": "logs/system.log"}
    
    approval_id = create_approval(
        conn=db_conn,
        user_id="user_123",
        session_id="sess_abc",
        action=action,
        params=params,
        ttl_seconds=60
    )
    
    # Coba konsumsi dari session yang berbeda (pencuri sesi)
    success = consume_approval(
        conn=db_conn,
        approval_id=approval_id,
        user_id="user_999",  # Beda user/session
        session_id="sess_xyz",
        action=action,
        params=params
    )
    
    assert success is False


def test_t_app_03_parameter_integrity_tampering(db_conn):
    """T-APP-02: Parameter diubah diam-diam setelah tiket dibuat -> Harus Ditolak."""
    action = "delete_file"
    original_params = {"path": "logs/system.log"}
    tampered_params = {"path": "etc/passwd"} # Parameter dimanipulasi
    
    approval_id = create_approval(
        conn=db_conn,
        user_id="user_123",
        session_id="sess_abc",
        action=action,
        params=original_params,
        ttl_seconds=60
    )
    
    # Coba konsumsi dengan parameter yang sudah diubah
    success = consume_approval(
        conn=db_conn,
        approval_id=approval_id,
        user_id="user_123",
        session_id="sess_abc",
        action=action,
        params=tampered_params
    )
    
    assert success is False


def test_t_app_04_atomic_double_consumption(db_conn):
    """T-APP-03: Tiket dicoba konsumsi dua kali (Replay Attack) -> Eksekusi kedua gagal."""
    action = "delete_file"
    params = {"path": "logs/system.log"}
    
    approval_id = create_approval(
        conn=db_conn,
        user_id="user_123",
        session_id="sess_abc",
        action=action,
        params=params,
        ttl_seconds=60
    )
    
    # Konsumsi pertama kali (Harus Berhasil)
    first_try = consume_approval(
        conn=db_conn,
        approval_id=approval_id,
        user_id="user_123",
        session_id="sess_abc",
        action=action,
        params=params
    )
    
    # Konsumsi kedua kali (Replay - Harus Gagal)
    second_try = consume_approval(
        conn=db_conn,
        approval_id=approval_id,
        user_id="user_123",
        session_id="sess_abc",
        action=action,
        params=params
    )
    
    assert first_try is True
    assert second_try is False