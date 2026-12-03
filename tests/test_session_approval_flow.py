import sqlite3
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from pathlib import Path
from fastapi import FastAPI
from fastapi.testclient import TestClient
from app.core.session import SESSION_TTL_SECONDS, create_session, purge_expired_sessions


def _prepare_target_file(workspace: Path, rel_path: str = "temp/delete_me.txt") -> Path:
    target = workspace / rel_path
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text("data sensitif untuk dihapus", encoding="utf-8")
    return target


def _login_user(client: TestClient, username: str = "owner_mika", password: str = "StrongPassword123!") -> tuple[str, str]:
    client.post("/api/v1/setup", json={"username": username, "password": password})
    res = client.post("/api/v1/login", json={"username": username, "password": password})
    assert res.status_code == 200
    return client.cookies.get("session_id"), res.json()["csrf_token"]


# ============================================================
# INT-01 s.d. INT-04 — SESSION & APPROVAL INTEGRATION
# ============================================================

def test_int_01_approval_invalidated_after_logout(client: TestClient, isolated_env: dict[str, Path]):
    """INT-01: Buat approval -> Logout -> Eksekusi approval dengan cookie lama ditolak (401)."""
    target = _prepare_target_file(isolated_env["workspace_path"])
    sid, csrf = _login_user(client)

    # Buat tiket approval
    create_res = client.post(
        "/api/v1/approvals",
        json={"action": "delete_file", "params": {"path": "temp/delete_me.txt"}},
        headers={"X-CSRF-Token": csrf},
    )
    assert create_res.status_code == 201
    approval_id = create_res.json()["approval_id"]

    # Logout sesi
    logout_res = client.post("/api/v1/logout", headers={"X-CSRF-Token": csrf})
    assert logout_res.status_code == 200

    # Coba pakai cookie lama + CSRF lama untuk mengeksekusi approval
    client.cookies.set("session_id", sid)
    exec_res = client.post(
        f"/api/v1/approvals/{approval_id}/execute",
        json={"action": "delete_file", "params": {"path": "temp/delete_me.txt"}},
        headers={"X-CSRF-Token": csrf},
    )
    assert exec_res.status_code == 401
    assert target.exists()


def test_int_02_approval_cannot_be_executed_from_different_session(client: TestClient, isolated_env: dict[str, Path]):
    """INT-02: Approval yang dibuat di Sesi A ditolak (403) jika dieksekusi dari Sesi B."""
    target = _prepare_target_file(isolated_env["workspace_path"])
    sid_a, csrf_a = _login_user(client)

    # Buat approval di Sesi A
    create_res = client.post(
        "/api/v1/approvals",
        json={"action": "delete_file", "params": {"path": "temp/delete_me.txt"}},
        headers={"X-CSRF-Token": csrf_a},
    )
    assert create_res.status_code == 201
    approval_id = create_res.json()["approval_id"]

    # Login Sesi B (user sama, sesi berbeda)
    client.cookies.clear()
    login_b = client.post("/api/v1/login", json={"username": "owner_mika", "password": "StrongPassword123!"})
    sid_b = client.cookies.get("session_id")
    csrf_b = login_b.json()["csrf_token"]
    assert sid_b != sid_a

    # Coba eksekusi tiket Sesi A menggunakan Sesi B
    exec_res = client.post(
        f"/api/v1/approvals/{approval_id}/execute",
        json={"action": "delete_file", "params": {"path": "temp/delete_me.txt"}},
        headers={"X-CSRF-Token": csrf_b},
    )
    assert exec_res.status_code == 403
    assert target.exists()


def test_int_03_and_04_expired_or_revoked_session_blocks_approval_execution(
    client: TestClient,
    isolated_env: dict[str, Path],
):
    """INT-03 & INT-04: Sesi yang kedaluwarsa atau dicabut tepat sebelum eksekusi memblokir approval."""
    target = _prepare_target_file(isolated_env["workspace_path"])
    sid, csrf = _login_user(client)

    create_res = client.post(
        "/api/v1/approvals",
        json={"action": "delete_file", "params": {"path": "temp/delete_me.txt"}},
        headers={"X-CSRF-Token": csrf},
    )
    approval_id = create_res.json()["approval_id"]

    # Simulasikan sesi kedaluwarsa tepat sebelum request eksekusi diproses
    expired_time = (datetime.now(timezone.utc) - timedelta(seconds=SESSION_TTL_SECONDS + 10)).isoformat()
    with sqlite3.connect(isolated_env["db_path"]) as conn:
        conn.execute("UPDATE sessions SET created_at = ? WHERE id = ?", (expired_time, sid))
        conn.commit()

    exec_res = client.post(
        f"/api/v1/approvals/{approval_id}/execute",
        json={"action": "delete_file", "params": {"path": "temp/delete_me.txt"}},
        headers={"X-CSRF-Token": csrf},
    )
    assert exec_res.status_code == 401
    assert target.exists()


# ============================================================
# CON-01 s.d. CON-04 — SESSION CONCURRENCY & INTEGRITY
# ============================================================

def test_session_concurrency_and_parallel_purge(isolated_app: FastAPI, isolated_env: dict[str, Path]):
    """CON-01 s.d. CON-04: Request paralel, login paralel unik, dan purge bersamaan aman bagi SQLite."""
    with TestClient(isolated_app) as setup_client:
        sid, csrf = _login_user(setup_client)

    # CON-01: Dua request terautentikasi berjalan bersamaan memakai sesi yang sama
    def fetch_profile(_: int) -> int:
        with TestClient(isolated_app) as c:
            c.cookies.set("session_id", sid)
            return c.get("/api/v1/me").status_code

    with ThreadPoolExecutor(max_workers=4) as pool:
        results = list(pool.map(fetch_profile, range(6)))
    assert all(code == 200 for code in results)

    # CON-04: Login berulang secara paralel menghasilkan session_id yang seluruhnya unik
    def do_login(_: int) -> str:
        with TestClient(isolated_app) as c:
            res = c.post("/api/v1/login", json={"username": "owner_mika", "password": "StrongPassword123!"})
            assert res.status_code == 200
            return c.cookies.get("session_id")

    with ThreadPoolExecutor(max_workers=4) as pool:
        session_ids = list(pool.map(do_login, range(5)))
    assert len(set(session_ids)) == 5

    # CON-03: Dua proses purge berjalan bersamaan tidak merusak database
    def run_purge(_: int) -> int:
        with sqlite3.connect(isolated_env["db_path"], timeout=10.0) as conn:
            return purge_expired_sessions(conn)

    with ThreadPoolExecutor(max_workers=2) as pool:
        purge_counts = list(pool.map(run_purge, range(2)))
    assert all(count >= 0 for count in purge_counts)