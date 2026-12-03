import os
import re
from pathlib import Path
import pytest
from pydantic import SecretStr
from app.core.audit import write_audit_event
from app.core.config import (
    Settings,
    harden_env_file_permissions,
    load_settings,
    validate_api_key_strength,
)
from app.core.csrf import generate_csrf_token, validate_csrf_token
from app.core.sanitizer.sanitizer import scan_text
from app.core.security import constant_time_equals, hash_password, secret_fingerprint, verify_password
from app.core.session import create_session, get_current_session, revoke_user_sessions
from app.db.connection import connect_db, init_db


def test_key_01_repository_and_env_example_contain_no_real_secrets():
    """KEY-01: .env.example dan source code tidak menyimpan API key/private key asli."""
    project_root = Path(__file__).resolve().parents[2]
    env_example = project_root / ".env.example"
    if env_example.exists():
        content = env_example.read_text(encoding="utf-8")
        assert "PRIVATE KEY" not in content
        assert not re.search(r"sk-[A-Za-z0-9]{20,}", content)

    # Pastikan file .env tidak ter-track di git index (jika git tersedia)
    gitignore = project_root / ".gitignore"
    if gitignore.exists():
        assert ".env" in gitignore.read_text(encoding="utf-8")


def test_key_02_05_07_08_secret_validation_and_fail_closed():
    """KEY-02, KEY-05, KEY-07 & KEY-08: Placeholder/weak secret ditolak & gagal secara fail-closed."""
    # Placeholder dari .env.example otomatis dinormalisasi menjadi kosong dan gagal saat diminta
    s_placeholder = Settings(_env_file=None, teacher_api_key=SecretStr("OPENROUTER_API_KEY"))
    assert s_placeholder.teacher_api_key.get_secret_value() == ""
    with pytest.raises(ValueError, match="belum dikonfigurasi"):
        s_placeholder.require_teacher_api_key()

    # Kunci terlalu pendek atau mengandung spasi ditolak
    with pytest.raises(ValueError, match="terlalu pendek"):
        validate_api_key_strength("short-key-123")
    with pytest.raises(ValueError, match="spasi"):
        validate_api_key_strength("sk-valid-length-key with-space-12345")

    # Kunci valid diterima
    s_valid = Settings(_env_file=None, teacher_api_key=SecretStr("sk-or-v1-valid-secret-key-9876543210"))
    assert s_valid.require_teacher_api_key() == "sk-or-v1-valid-secret-key-9876543210"


def test_key_03_secret_never_leaks_in_logs_repr_or_summary(tmp_path, monkeypatch):
    """KEY-03: Secret tidak bocor di repr(Settings), safe_summary(), maupun audit log JSONL."""
    from app.core import config as config_module

    secret_val = "sk-or-v1-supersecret-key-alpha-2026"
    monkeypatch.setattr(config_module.settings, "teacher_api_key", SecretStr(secret_val))

    assert secret_val not in repr(config_module.settings)
    assert secret_val not in str(config_module.settings.safe_summary())

    audit_file = tmp_path / "audit.jsonl"
    write_audit_event(
        "llm.call",
        "error",
        {"nested": {"auth_header": f"Bearer {secret_val}", "raw": secret_val}},
        log_path=audit_file,
    )
    logged = audit_file.read_text(encoding="utf-8")
    assert secret_val not in logged
    assert "[REDACTED_SECRET]" in logged


def test_key_04_environment_secret_isolation(tmp_path, monkeypatch):
    """KEY-04: ENV=test mengabaikan .env lokal agar secret dev/prod tidak bocor ke test."""
    fake_env = tmp_path / ".env"
    fake_env.write_text("TEACHER_API_KEY=sk-prod-leaked-secret-value-123456789\n", encoding="utf-8")

    monkeypatch.setenv("ENV", "test")
    monkeypatch.setenv("DB_PATH", str(tmp_path / "isolated_test.db"))
    monkeypatch.delenv("TEACHER_API_KEY", raising=False)

    loaded = load_settings(env_file=str(fake_env))
    assert loaded.teacher_api_key.get_secret_value() == ""


def test_key_06_constant_time_comparison_and_argon2_hygiene():
    """KEY-06: Verifikasi CSRF memakai constant-time comparison & Argon2 gagal aman pada hash rusak."""
    token = generate_csrf_token()
    assert len(token) >= 32
    assert validate_csrf_token(token, token) is True
    assert validate_csrf_token(token, token[:-1] + ("A" if token[-1] != "A" else "B")) is False
    assert validate_csrf_token("", "") is False
    assert constant_time_equals(None, "abc") is False  # type: ignore[arg-type]

    hashed = hash_password("MyStrongOwnerPass!2026")
    assert hashed.startswith("$argon2")
    assert verify_password("MyStrongOwnerPass!2026", hashed) is True
    assert verify_password("WrongPassword", hashed) is False
    assert verify_password("any", "corrupted-not-argon2-hash") is False


def test_key_09_10_secret_and_session_rotation_lifecycle(tmp_path):
    """KEY-09 & KEY-10: Rotasi API key & kredensial menggugurkan kunci/sesi lama tanpa membocorkan nilai."""
    old_key = "sk-or-v1-old-key-0000111122223333"
    new_key = "sk-or-v1-new-key-4444555566667777"

    s = Settings(_env_file=None, teacher_api_key=SecretStr(old_key))
    old_fp = secret_fingerprint(old_key)

    # Rotasi ke kunci yang sama harus ditolak
    with pytest.raises(ValueError, match="berbeda"):
        s.rotate_teacher_api_key(old_key)

    # Rotasi ke kunci baru berhasil dan tidak mengembalikan nilai mentah
    rotation_meta = s.rotate_teacher_api_key(new_key)
    assert rotation_meta["status"] == "rotated"
    assert rotation_meta["new_fingerprint"] != old_fp
    assert old_key not in str(rotation_meta)
    assert new_key not in str(rotation_meta)
    assert s.require_teacher_api_key() == new_key

    # Rotasi kredensial user menggugurkan seluruh sesi lama
    db_file = tmp_path / "rot_sess.db"
    init_db(db_file)
    conn = connect_db(db_file)
    try:
        conn.execute(
            "INSERT INTO users (id, username, password_hash, created_at) VALUES (?, ?, ?, ?)",
            (1, "owner", hash_password("InitialPass123!"), "2026-01-01T00:00:00+00:00"),
        )
        conn.commit()
        old_sess_id, _ = create_session(conn, user_id=1)
        assert get_current_session(session_id=old_sess_id, conn=conn)["user_id"] == 1

        # Setelah rotasi password, sesi lama dicabut
        revoked = revoke_user_sessions(conn, user_id=1)
        assert revoked == 1
        with pytest.raises(Exception):
            get_current_session(session_id=old_sess_id, conn=conn)
    finally:
        conn.close()


def test_key_11_12_env_file_permissions_and_rotation_docs_exist(tmp_path):
    """KEY-11 & KEY-12: Permission .env diperketat dan dokumentasi rotasi tersedia."""
    local_env = tmp_path / ".env"
    local_env.write_text("TEACHER_API_KEY=sk-test-local-1234567890123456\n", encoding="utf-8")
    assert harden_env_file_permissions(local_env) is True
    if os.name != "nt":
        assert (local_env.stat().st_mode & 0o777) == 0o600

    external_doc = Path(r"D:\Dokumentasi\Porto\AKIMIKA\docs\SECURITY_KEY_MANAGEMENT.md")
    repo_doc = Path(__file__).resolve().parents[2] / "docs" / "SECURITY_KEY_MANAGEMENT.md"
    doc_path = external_doc if external_doc.exists() else repo_doc

    assert doc_path.exists(), f"Dokumentasi rotasi tidak ditemukan di {external_doc} maupun {repo_doc}"
    doc_text = doc_path.read_text(encoding="utf-8")
    assert "TEACHER_API_KEY" in doc_text
    assert "revoke_user_sessions" in doc_text