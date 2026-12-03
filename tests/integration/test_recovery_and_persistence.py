import sqlite3
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from pathlib import Path
from fastapi import FastAPI
from fastapi.testclient import TestClient
from app.core.api.v1.approvals import get_audit_log_path, get_workspace_root
from app.core.memory import purge_expired_memories
from app.core.permissions import consume_approval
from app.core.session import SESSION_TTL_SECONDS, purge_expired_sessions
from app.db.connection import get_db
from app.main import create_app


def _build_restarted_client(isolated_env: dict[str, Path]) -> TestClient:
    """Bangun instance aplikasi Mika baru yang terhubung ke DB & workspace yang sama (simulasi restart)."""
    restarted_app = create_app()

    def override_get_db():
        yield from get_db(isolated_env["db_path"])

    restarted_app.dependency_overrides[get_db] = override_get_db
    restarted_app.dependency_overrides[get_workspace_root] = lambda: isolated_env["workspace_path"]
    restarted_app.dependency_overrides[get_audit_log_path] = lambda: isolated_env["audit_log_path"]
    return TestClient(restarted_app)


# ============================================================
# SKENARIO PRIORITAS A — CRASH SETELAH APPROVAL DIKONSUMSI
# ============================================================

def test_crash_after_approval_consumed_blocks_replay_after_restart(
    client: TestClient,
    isolated_env: dict[str, Path],
):
    """Prioritas A: Tiket dikonsumsi -> proses crash sebelum tool selesai -> restart -> retry ditolak (403)."""
    target_file = isolated_env["workspace_path"] / "critical.txt"
    target_file.write_text("jangan dihapus dua kali", encoding="utf-8")

    client.post("/api/v1/setup", json={"username": "owner_mika", "password": "StrongPassword123!"})
    login = client.post("/api/v1/login", json={"username": "owner_mika", "password": "StrongPassword123!"})
    sid = client.cookies.get("session_id")
    csrf = login.json()["csrf_token"]
    headers = {"X-CSRF-Token": csrf}

    # 1. Buat tiket approval valid
    req = client.post(
        "/api/v1/approvals",
        json={"action": "delete_file", "params": {"path": "critical.txt"}},
        headers=headers,
    )
    assert req.status_code == 201
    approval_id = req.json()["approval_id"]

    # 2. Simulasikan backend mengonsumsi tiket secara atomik, lalu proses CRASH sebelum execute_tool berjalan
    with sqlite3.connect(isolated_env["db_path"]) as conn:
        user_id = str(conn.execute("SELECT user_id FROM sessions WHERE id = ?", (sid,)).fetchone()[0])
        consumed = consume_approval(
            conn=conn,
            approval_id=approval_id,
            user_id=user_id,
            session_id=sid,
            action="delete_file",
            params={"path": "critical.txt"},
        )
        assert consumed is True

    # File masih ada karena proses crash sebelum tool selesai
    assert target_file.exists()

    # 3. Aplikasi dijalankan kembali (restart) dan request eksekusi dikirim ulang
    with _build_restarted_client(isolated_env) as restarted_client:
        restarted_client.cookies.set("session_id", sid)
        retry_res = restarted_client.post(
            f"/api/v1/approvals/{approval_id}/execute",
            json={"action": "delete_file", "params": {"path": "critical.txt"}},
            headers=headers,
        )
        # Tiket tidak boleh hidup kembali; wajib ditolak 403
        assert retry_res.status_code == 403
        assert target_file.exists()


# ============================================================
# REC-01 s.d. REC-06 — PERSISTENCE & LIFECYCLE SETELAH RESTART
# ============================================================

def test_rec_01_to_06_state_persistence_and_cleanup_across_restart(
    client: TestClient,
    isolated_env: dict[str, Path],
):
    """REC-01..06: Verifikasi perilaku session, approval, dan memory sebelum & sesudah restart."""
    client.post("/api/v1/setup", json={"username": "owner_mika", "password": "StrongPassword123!"})

    # Buat Sesi 1 (akan tetap aktif)
    login_1 = client.post("/api/v1/login", json={"username": "owner_mika", "password": "StrongPassword123!"})
    sid_active = client.cookies.get("session_id")
    csrf_active = login_1.json()["csrf_token"]
    headers_active = {"X-CSRF-Token": csrf_active}

    # Buat Sesi 2 (akan di-logout sebelum restart)
    client.cookies.clear()
    login_2 = client.post("/api/v1/login", json={"username": "owner_mika", "password": "StrongPassword123!"})
    sid_logged_out = client.cookies.get("session_id")
    csrf_logged_out = login_2.json()["csrf_token"]
    assert client.post("/api/v1/logout", headers={"X-CSRF-Token": csrf_logged_out}).status_code == 200

    # Kembali pakai Sesi 1 untuk membuat memori & tiket approval
    client.cookies.set("session_id", sid_active)

    # Memory long-term & short-term (yang kedaluwarsa saat restart)
    res_long = client.post(
        "/api/v1/memory",
        json={"content": "Preferensi permanen pemilik.", "scope": "long_term"},
        headers=headers_active,
    )
    long_id = res_long.json()["id"]

    res_short = client.post(
        "/api/v1/memory",
        json={"content": "Catatan sementara singkat.", "scope": "short_term", "ttl_seconds": 60},
        headers=headers_active,
    )
    short_id = res_short.json()["id"]

    # Approval pending (belum dieksekusi sebelum restart)
    target_pending = isolated_env["workspace_path"] / "after_restart.txt"
    target_pending.write_text("hapus setelah restart", encoding="utf-8")
    req_pending = client.post(
        "/api/v1/approvals",
        json={"action": "delete_file", "params": {"path": "after_restart.txt"}},
        headers=headers_active,
    )
    pending_id = req_pending.json()["approval_id"]

    # Mundurkan expires_at short_term memory agar sudah kedaluwarsa saat restart dijalankan
    expired_ts = (datetime.now(timezone.utc) - timedelta(minutes=5)).isoformat()
    with sqlite3.connect(isolated_env["db_path"]) as conn:
        conn.execute("UPDATE memory SET expires_at = ? WHERE id = ?", (expired_ts, short_id))
        conn.commit()
        # Simulasikan startup cleanup yang dijalankan lifespan pada DB target
        purge_expired_memories(conn)
        purge_expired_sessions(conn)

    # Jalankan ulang aplikasi (REC-06)
    with _build_restarted_client(isolated_env) as restarted:
        # REC-01: Sesi aktif bertahan, sesi yang sudah logout tetap ditolak
        restarted.cookies.set("session_id", sid_active)
        assert restarted.get("/api/v1/me").status_code == 200

        restarted.cookies.set("session_id", sid_logged_out)
        assert restarted.get("/api/v1/me").status_code == 401

        # REC-04: Memory long-term bertahan, memory short-term kedaluwarsa terhapus
        restarted.cookies.set("session_id", sid_active)
        mem_items = restarted.get("/api/v1/memory").json()["items"]
        mem_ids = [m["id"] for m in mem_items]
        assert long_id in mem_ids
        assert short_id not in mem_ids

        # REC-02: Approval pending yang belum kedaluwarsa masih dapat dieksekusi oleh sesi sah setelah restart
        exec_pending = restarted.post(
            f"/api/v1/approvals/{pending_id}/execute",
            json={"action": "delete_file", "params": {"path": "after_restart.txt"}},
            headers=headers_active,
        )
        assert exec_pending.status_code == 200
        assert not target_pending.exists()


# ============================================================
# CON-02 & CON-04 — PARALLEL MEMORY READ/WRITE & CONCURRENT PURGE
# ============================================================

def test_concurrent_memory_read_write_and_purge(isolated_app: FastAPI, isolated_env: dict[str, Path]):
    """CON-02 & CON-04: Write/read memori paralel dan purge bersamaan berjalan tanpa korupsi DB."""
    with TestClient(isolated_app) as setup_c:
        setup_c.post("/api/v1/setup", json={"username": "owner_mika", "password": "StrongPassword123!"})
        login = setup_c.post("/api/v1/login", json={"username": "owner_mika", "password": "StrongPassword123!"})
        sid = setup_c.cookies.get("session_id")
        csrf = login.json()["csrf_token"]

    def worker(idx: int) -> int:
        if idx % 3 == 0:
            with sqlite3.connect(isolated_env["db_path"], timeout=10.0) as conn:
                purge_expired_memories(conn)
                purge_expired_sessions(conn)
            return 200

        with TestClient(isolated_app) as c:
            c.cookies.set("session_id", sid)
            if idx % 3 == 1:
                return c.post(
                    "/api/v1/memory",
                    json={"content": f"Catatan paralel #{idx}", "scope": "long_term"},
                    headers={"X-CSRF-Token": csrf},
                ).status_code
            return c.get("/api/v1/memory").status_code

    with ThreadPoolExecutor(max_workers=4) as pool:
        codes = list(pool.map(worker, range(9)))

    assert all(code in (200, 201) for code in codes)