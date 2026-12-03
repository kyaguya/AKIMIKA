import sqlite3
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from fastapi import FastAPI
from fastapi.testclient import TestClient


def _init_session(client: TestClient) -> tuple[str, str]:
    client.post("/api/v1/setup", json={"username": "owner_mika", "password": "StrongPassword123!"})
    res = client.post("/api/v1/login", json={"username": "owner_mika", "password": "StrongPassword123!"})
    sid = client.cookies.get("session_id")
    assert sid is not None
    return sid, res.json()["csrf_token"]


# ============================================================
# APP-11 — RACE CONDITION & ATOMIC CONSUMPTION
# ============================================================

def test_app_11_concurrent_approval_execution_only_succeeds_once(
    isolated_app: FastAPI,
    isolated_env: dict[str, Path],
):
    """APP-11: Beberapa thread mengeksekusi tiket approval sama bersamaan -> tepat 1 berhasil (200), sisanya 403."""
    target = isolated_env["workspace_path"] / "race_target.txt"
    target.write_text("hapus sekali saja", encoding="utf-8")

    with TestClient(isolated_app) as setup_client:
        sid, csrf = _init_session(setup_client)
        req = setup_client.post(
            "/api/v1/approvals",
            json={"action": "delete_file", "params": {"path": "race_target.txt"}},
            headers={"X-CSRF-Token": csrf},
        )
        assert req.status_code == 201
        approval_id = req.json()["approval_id"]

    def attempt_execute(_: int) -> int:
        with TestClient(isolated_app) as c:
            c.cookies.set("session_id", sid)
            resp = c.post(
                f"/api/v1/approvals/{approval_id}/execute",
                json={"action": "delete_file", "params": {"path": "race_target.txt"}},
                headers={"X-CSRF-Token": csrf},
            )
            return resp.status_code

    with ThreadPoolExecutor(max_workers=5) as pool:
        statuses = list(pool.map(attempt_execute, range(6)))

    assert statuses.count(200) == 1
    assert statuses.count(403) == 5
    assert not target.exists()


# ============================================================
# PARTIAL FAILURE, PATH TRAVERSAL & DECODING ERROR RESILIENCE
# ============================================================

def test_tool_partial_failure_does_not_revive_consumed_ticket(
    client: TestClient,
    isolated_env: dict[str, Path],
):
    """Partial failure: Ketika tool gagal (file hilang/biner/traversal), tiket tetap consumed & tak bisa di-replay."""
    _, csrf = _init_session(client)
    headers = {"X-CSRF-Token": csrf}

    # Skenario 1: File tidak ditemukan saat delete_file -> HTTP 400, tiket tetap 'consumed' (tidak bisa dipakai ulang)
    req_missing = client.post(
        "/api/v1/approvals",
        json={"action": "delete_file", "params": {"path": "tidak_ada.txt"}},
        headers=headers,
    )
    missing_id = req_missing.json()["approval_id"]

    exec_1 = client.post(
        f"/api/v1/approvals/{missing_id}/execute",
        json={"action": "delete_file", "params": {"path": "tidak_ada.txt"}},
        headers=headers,
    )
    assert exec_1.status_code == 400

    # Buat file sekarang dan coba replay tiket yang tadi gagal -> wajib ditolak 403!
    (isolated_env["workspace_path"] / "tidak_ada.txt").write_text("baru muncul", encoding="utf-8")
    replay_after_fail = client.post(
        f"/api/v1/approvals/{missing_id}/execute",
        json={"action": "delete_file", "params": {"path": "tidak_ada.txt"}},
        headers=headers,
    )
    assert replay_after_fail.status_code == 403
    assert (isolated_env["workspace_path"] / "tidak_ada.txt").exists()

    # Skenario 2: UnicodeDecodeError pada file biner -> error terkendali (400), tidak crash (500)
    binary_file = isolated_env["workspace_path"] / "binary.bin"
    binary_file.write_bytes(b"\xff\xfe\x00\x89PNG\r\n")

    req_bin = client.post(
        "/api/v1/approvals",
        json={"action": "read_file", "params": {"path": "binary.bin"}},
        headers=headers,
    )
    bin_id = req_bin.json()["approval_id"]
    exec_bin = client.post(
        f"/api/v1/approvals/{bin_id}/execute",
        json={"action": "read_file", "params": {"path": "binary.bin"}},
        headers=headers,
    )
    assert exec_bin.status_code == 400
    assert "UTF-8" in exec_bin.json()["detail"]

    # Skenario 3: Path traversal keluar dari sandbox workspace -> ditolak (400)
    req_trav = client.post(
        "/api/v1/approvals",
        json={"action": "read_file", "params": {"path": "../../outside_secret.txt"}},
        headers=headers,
    )
    trav_id = req_trav.json()["approval_id"]
    exec_trav = client.post(
        f"/api/v1/approvals/{trav_id}/execute",
        json={"action": "read_file", "params": {"path": "../../outside_secret.txt"}},
        headers=headers,
    )
    assert exec_trav.status_code == 400
    assert "sandbox" in exec_trav.json()["detail"].lower()

    # Pastikan status seluruh tiket di DB adalah 'consumed' (tidak ada yang kembali ke 'pending')
    with sqlite3.connect(isolated_env["db_path"]) as conn:
        statuses = [r[0] for r in conn.execute("SELECT status FROM approvals").fetchall()]
    assert all(st == "consumed" for st in statuses)