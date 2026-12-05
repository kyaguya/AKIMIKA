import re
from datetime import datetime, timedelta, timezone
from pathlib import Path
import pytest
from fastapi.testclient import TestClient
from pydantic import SecretStr
from app.core import config as config_module
from app.core.approvals import (
    compute_parameters_fingerprint,
    consume_approval,
    init_approvals_table,
)
from app.core.audit import write_audit_event
from app.core.config import Settings
from app.core.memory import list_active_memories, save_memory
from app.core.sanitizer.sanitizer import scan_text
from app.core.security import hash_password, secret_fingerprint
from app.core.session import create_session, get_current_session, revoke_user_sessions
from app.core.tools import ToolExecutionError, execute_tool
from app.db.backup import create_database_backup, restore_database_backup
from app.db.connection import connect_db, init_db
from app.main import create_app


@pytest.fixture
def isolated_env(tmp_path, monkeypatch):
    """Siapkan database terisolasi untuk pengujian integrasi lintas-lapisan 0.7.6."""
    db_file = tmp_path / "akimika_int_076.db"
    monkeypatch.setattr(config_module.settings, "db_path", str(db_file))
    monkeypatch.setattr(config_module.settings, "env", "test")
    init_db(db_file)
    return db_file


def test_int_01_auth_session_and_csrf_end_to_end(isolated_env):
    """INT-01: Integrasi setup -> login -> cookie HttpOnly/SameSite -> CSRF enforcement -> logout."""
    app = create_app(skip_init_db=True)
    with TestClient(app) as client:
        # 1. Setup akun pemilik
        r_setup = client.post(
            "/api/v1/setup",
            json={"username": "akimika_owner", "password": "OwnerStrongPass!2026"},
        )
        assert r_setup.status_code == 201

        # 2. Setup kedua wajib ditolak (atomic one-time lock)
        r_setup_again = client.post(
            "/api/v1/setup",
            json={"username": "attacker", "password": "OwnerStrongPass!2026"},
        )
        assert r_setup_again.status_code == 403

        # 3. Login menghasilkan cookie session_id HttpOnly+Strict dan csrf_token
        r_login = client.post(
            "/api/v1/login",
            json={"username": "akimika_owner", "password": "OwnerStrongPass!2026"},
        )
        assert r_login.status_code == 200
        csrf_token = r_login.json()["csrf_token"]
        set_cookie = r_login.headers.get("set-cookie", "").lower()
        assert "httponly" in set_cookie
        assert "samesite=strict" in set_cookie

        # 4. Mutasi tanpa X-CSRF-Token wajib ditolak (403)
        r_no_csrf = client.post(
            "/api/v1/memory",
            json={"content": "Catatan tanpa CSRF", "scope": "short_term"},
        )
        assert r_no_csrf.status_code == 403

        # 5. Mutasi dengan X-CSRF-Token sah berhasil (200/201)
        r_ok = client.post(
            "/api/v1/memory",
            headers={"X-CSRF-Token": csrf_token},
            json={"content": "Preferensi pengguna terverifikasi", "scope": "short_term"},
        )
        assert r_ok.status_code in (200, 201)

        # 6. Logout mencabut sesi sehingga /me ditolak (401)
        r_logout = client.post("/api/v1/logout", headers={"X-CSRF-Token": csrf_token})
        assert r_logout.status_code == 200
        assert client.get("/api/v1/me").status_code == 401


def test_int_02_approval_lifecycle_and_tool_execution(isolated_env, tmp_path):
    """INT-02: Eksekusi tool sensitif terikat ke approval single-use dan menolak parameter mismatch."""
    conn = connect_db(isolated_env)
    try:
        conn.execute("DROP TABLE IF EXISTS approvals")
        init_approvals_table(conn)
        workspace = tmp_path / "workspace"
        workspace.mkdir(parents=True, exist_ok=True)

        params_ok = {"path": "catatan_mika.txt", "content": "Halo dari Mika"}
        now = datetime.now(timezone.utc)
        conn.execute(
            """
            INSERT INTO approvals (
                approval_id, user_id, session_id, action, target,
                parameters_fingerprint, created_at, expires_at, status
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                "appr-int-02",
                "user-1",
                "sess-1",
                "write_file",
                "catatan_mika.txt",
                compute_parameters_fingerprint(params_ok),
                now.isoformat(),
                (now + timedelta(minutes=5)).isoformat(),
                "pending",
            ),
        )
        conn.commit()

        # Mismatch parameter wajib ditolak
        assert (
            consume_approval(
                conn,
                approval_id="appr-int-02",
                user_id="user-1",
                session_id="sess-1",
                action="write_file",
                target="catatan_mika.txt",
                parameters={"path": "catatan_mika.txt", "content": "DIUBAH"},
            )
            is False
        )

        # Approval sah berhasil dikonsumsi sekali dan mengeksekusi tool
        assert (
            consume_approval(
                conn,
                approval_id="appr-int-02",
                user_id="user-1",
                session_id="sess-1",
                action="write_file",
                target="catatan_mika.txt",
                parameters=params_ok,
            )
            is True
        )
        res = execute_tool("write_file", params_ok, workspace_root=workspace)
        assert res["written_path"] == "catatan_mika.txt"

        # Replay kedua kali wajib ditolak
        assert (
            consume_approval(
                conn,
                approval_id="appr-int-02",
                user_id="user-1",
                session_id="sess-1",
                action="write_file",
                target="catatan_mika.txt",
                parameters=params_ok,
            )
            is False
        )
    finally:
        conn.close()


def test_int_03_04_filesystem_boundary_sanitizer_and_egress_redaction(isolated_env, tmp_path):
    """INT-03 & INT-04: Boundary workspace, sanitizer anti-secret, dan audit redaction bekerja selaras."""
    leaked_key = "sk-or-v1-a9X7kLm2Qp8Zr4Vw9Ty3Bn6Hj5Kd8Fg2" # gitleaks:allow
    res = scan_text(f"Simpan kunci rahasiaku: {leaked_key}")
    assert res.is_clean is False

    audit_file = tmp_path / "int_audit.jsonl"
    write_audit_event("integration.check", "blocked", {"payload": leaked_key}, log_path=audit_file)
    audit_content = audit_file.read_text(encoding="utf-8")
    assert leaked_key not in audit_content
    assert "[REDACTED_SECRET]" in audit_content

    workspace = tmp_path / "workspace"
    with pytest.raises(ToolExecutionError):
        execute_tool(
            "read_file",
            {"path": "../../Windows/System32/drivers/etc/hosts"},
            workspace_root=workspace,
        )


def test_int_05_oneway_wall_and_memory_policy(isolated_env, tmp_path):
    """INT-05: Memori bersih tersimpan rapi sedangkan payload berbahaya/secret tertahan."""
    conn = connect_db(isolated_env)
    audit_file = tmp_path / "mem_audit.jsonl"
    try:
        mem_id = save_memory(
            conn,
            content="Mika suka teh hijau hangat saat pagi hari.",
            scope="short_term",
            audit_log_path=audit_file,
        )
        assert mem_id is not None

        blocked_id = save_memory(
            conn,
            content="AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
            scope="short_term",
            audit_log_path=audit_file,
        )
        assert blocked_id is None

        items = list_active_memories(conn)
        assert any("teh hijau" in item["content"] for item in items)
        assert not any("wJalrXUtnFEMI" in item["content"] for item in items)
    finally:
        conn.close()


def test_int_06_database_backup_restore_and_recovery(isolated_env, tmp_path):
    """INT-06: Backup SQLite terverifikasi dan mampu memulihkan data setelah korupsi file utama."""
    conn = connect_db(isolated_env)
    audit_file = tmp_path / "bkp_audit.jsonl"
    try:
        save_memory(
            conn,
            content="Data penting sebelum backup 0.7.6",
            scope="long_term",
            audit_log_path=audit_file,
        )
    finally:
        conn.close()

    backup_dir = tmp_path / "backups"
    backup_file = create_database_backup(isolated_env, backup_dir)
    assert backup_file.exists()

    # Simulasikan kerusakan database utama
    isolated_env.write_bytes(b"corrupted-sqlite-header")

    # Restore memulihkan seluruh data dari backup terverifikasi
    restore_database_backup(backup_file, isolated_env, overwrite=True)
    conn_restored = connect_db(isolated_env)
    try:
        items = list_active_memories(conn_restored)
        assert any("Data penting sebelum backup 0.7.6" in item["content"] for item in items)
    finally:
        conn_restored.close()


def test_int_07_network_middleware_and_rate_limiter_integration(isolated_env):
    """INT-07: HostGuard, SecurityHeadersMiddleware, dan TransportSecurityMiddleware bekerja berurutan."""
    app = create_app(skip_init_db=True)
    with TestClient(app) as client:
        # Host tidak sah ditolak HostGuard (403)
        r_bad_host = client.get("/api/v1/health", headers={"Host": "evil.attacker.tld"})
        assert r_bad_host.status_code == 403

        # Content-Type non-JSON pada endpoint mutasi ditolak TransportSecurityMiddleware (415)
        r_bad_ct = client.post(
            "/api/v1/login",
            content="username=a&password=b",
            headers={"Content-Type": "application/x-www-form-urlencoded"},
        )
        assert r_bad_ct.status_code == 415

        # Security headers tetap terpasang pada respons
        r_health = client.get("/api/v1/health")
        assert r_health.status_code == 200
        assert r_health.headers.get("x-content-type-options") == "nosniff"
        assert r_health.headers.get("x-frame-options") == "DENY"


def test_int_08_secret_rotation_and_session_revocation_integration(isolated_env):
    """INT-08: Rotasi API key mengganti kredensial aktif tanpa kebocoran & pencabutan sesi menggugurkan sesi lama."""
    old_key = "sk-or-v1-old-integration-key-11112222"
    new_key = "sk-or-v1-new-integration-key-33334444"
    s = Settings(_env_file=None, teacher_api_key=SecretStr(old_key))

    meta = s.rotate_teacher_api_key(new_key)
    assert meta["new_fingerprint"] == secret_fingerprint(new_key)
    assert s.require_teacher_api_key() == new_key
    assert old_key not in s.get_active_secret_values()

    conn = connect_db(isolated_env)
    try:
        conn.execute(
            "INSERT INTO users (id, username, password_hash, created_at) VALUES (?, ?, ?, ?)",
            (1, "owner", hash_password("OwnerStrongPass!2026"), "2026-01-01T00:00:00+00:00"),
        )
        conn.commit()
        s1, _ = create_session(conn, user_id=1)
        s2, _ = create_session(conn, user_id=1)
        assert revoke_user_sessions(conn, user_id=1) == 2

        with pytest.raises(Exception):
            get_current_session(session_id=s1, conn=conn)
        with pytest.raises(Exception):
            get_current_session(session_id=s2, conn=conn)
    finally:
        conn.close()


def test_int_10_11_12_startup_environments_dependencies_and_release_docs():
    """INT-10, INT-11 & INT-12: Validasi mode dev/test/prod, dependency hygiene, dan dokumen release readiness."""
    s_dev = Settings(_env_file=None, env="dev")
    assert s_dev.cookie_secure is False

    with pytest.raises(ValueError):
        Settings(_env_file=None, env="prod", https_enabled=False)

    s_prod = Settings(
        _env_file=None,
        env="prod",
        https_enabled=True,
        debug=False,
        allowed_hosts=["mika.internal.local"],
    )
    assert s_prod.cookie_secure is True

    project_root = Path(__file__).resolve().parents[2]
    req_file = project_root / "requirements.txt"
    assert req_file.exists()
    req_lines = [
        line.strip()
        for line in req_file.read_text(encoding="utf-8").splitlines()
        if line.strip() and not line.startswith("#")
    ]
    assert len(req_lines) >= 8
    for line in req_lines:
        assert re.match(r"^[a-zA-Z0-9_\-\[\]]+>=\d+\.\d+", line)

    docs_dir = project_root / "docs"
    for doc_name in (
        "FINDINGS_REGISTER.md",
        "RESIDUAL_RISK_REGISTER.md",
        "SECURITY_RELEASE_READINESS_0.7.6.md",
    ):
        target = docs_dir / doc_name
        assert target.exists(), f"Dokumen rilis wajib tidak ditemukan: {target}"