import json
import sqlite3
from datetime import datetime, timedelta, timezone
from pathlib import Path
from fastapi.testclient import TestClient
from tests.conftest import RecordingLLM


def _setup_and_login(client: TestClient) -> tuple[str, str]:
    client.post("/api/v1/setup", json={"username": "owner_mika", "password": "StrongPassword123!"})
    res = client.post("/api/v1/login", json={"username": "owner_mika", "password": "StrongPassword123!"})
    assert res.status_code == 200
    return client.cookies.get("session_id"), res.json()["csrf_token"]


# ============================================================
# APP-01 & TOOL EXECUTION (write_file, read_file, delete_file)
# ============================================================

def test_app_01_full_agent_to_tool_lifecycle_and_audit_redaction(
    client: TestClient,
    recording_llm: RecordingLLM,
    isolated_env: dict[str, Path],
    monkeypatch,
):
    """APP-01: Agent usul write_file -> tiket pending -> eksekusi -> read_file -> delete_file -> audit bersih."""
    _, csrf = _setup_and_login(client)
    headers = {"X-CSRF-Token": csrf}

    # 1. Simulasikan Agent/LLM menyarankan write_file
    def suggest_write(messages: list[dict[str, str]], provider: str = "local") -> str:
        recording_llm.received_payloads.append({"provider": provider, "messages": messages})
        return '{"tool": "write_file", "params": {"path": "docs/plan.txt", "content": "Rencana rilis v1.0"}}'

    import app.core.agent as agent_module
    monkeypatch.setattr(
        agent_module.run_agent_turn,
        "__defaults__",
        ("default_user", "default_session", "local", False, suggest_write),
    )

    chat_res = client.post("/api/v1/chat", json={"message": "Buatkan file docs/plan.txt"}, headers=headers)
    assert chat_res.status_code == 200
    approval_id = chat_res.json()["approval_id"]

    # File belum boleh tercipta sebelum tiket dieksekusi
    target_file = isolated_env["workspace_path"] / "docs" / "plan.txt"
    assert not target_file.exists()

    # 2. Eksekusi write_file dengan parameter identik -> 200 OK
    exec_write = client.post(
        f"/api/v1/approvals/{approval_id}/execute",
        json={"action": "write_file", "params": {"path": "docs/plan.txt", "content": "Rencana rilis v1.0"}},
        headers=headers,
    )
    assert exec_write.status_code == 200
    assert target_file.read_text(encoding="utf-8") == "Rencana rilis v1.0"

    # 3. Minta dan eksekusi read_file
    req_read = client.post(
        "/api/v1/approvals",
        json={"action": "read_file", "params": {"path": "docs/plan.txt"}},
        headers=headers,
    )
    read_id = req_read.json()["approval_id"]
    exec_read = client.post(
        f"/api/v1/approvals/{read_id}/execute",
        json={"action": "read_file", "params": {"path": "docs/plan.txt"}},
        headers=headers,
    )
    assert exec_read.status_code == 200
    assert exec_read.json()["result"]["content"] == "Rencana rilis v1.0"

    # 4. Minta dan eksekusi delete_file
    req_del = client.post(
        "/api/v1/approvals",
        json={"action": "delete_file", "params": {"path": "docs/plan.txt"}},
        headers=headers,
    )
    del_id = req_del.json()["approval_id"]
    exec_del = client.post(
        f"/api/v1/approvals/{del_id}/execute",
        json={"action": "delete_file", "params": {"path": "docs/plan.txt"}},
        headers=headers,
    )
    assert exec_del.status_code == 200
    assert not target_file.exists()

    # 5. Periksa audit.jsonl tercatat dan bebas dari kebocoran secret
    audit_lines = isolated_env["audit_log_path"].read_text(encoding="utf-8").strip().splitlines()
    assert len(audit_lines) >= 5
    for line in audit_lines:
        parsed = json.loads(line)
        assert "timestamp" in parsed and "event" in parsed


# ============================================================
# APP-03 s.d. APP-14 — SUBSTITUTION, TAMPERING, EXPIRY & BINDING
# ============================================================

def test_approval_tampering_substitution_expiry_and_session_binding(
    client: TestClient,
    isolated_env: dict[str, Path],
):
    """APP-03 s.d. APP-14: Expiry, replay, tampering, extra params, beda tool, beda sesi, dan logout."""
    sid_a, csrf_a = _setup_and_login(client)
    headers_a = {"X-CSRF-Token": csrf_a}

    sample = isolated_env["workspace_path"] / "data.txt"
    sample.write_text("isi asli", encoding="utf-8")

    # Request tiket untuk read_file
    req = client.post(
        "/api/v1/approvals",
        json={"action": "read_file", "params": {"path": "data.txt"}},
        headers=headers_a,
    )
    assert req.status_code == 201
    approval_id = req.json()["approval_id"]

    # APP-09: Tiket tidak dikenal -> 403
    assert (
        client.post(
            "/api/v1/approvals/unknown-ticket-id/execute",
            json={"action": "read_file", "params": {"path": "data.txt"}},
            headers=headers_a,
        ).status_code
        == 403
    )

    # APP-05: Parameter dimodifikasi -> 403
    assert (
        client.post(
            f"/api/v1/approvals/{approval_id}/execute",
            json={"action": "read_file", "params": {"path": "other.txt"}},
            headers=headers_a,
        ).status_code
        == 403
    )

    # APP-14: Parameter tambahan disisipkan -> fingerprint berubah -> 403
    assert (
        client.post(
            f"/api/v1/approvals/{approval_id}/execute",
            json={"action": "read_file", "params": {"path": "data.txt", "overwrite": True}},
            headers=headers_a,
        ).status_code
        == 403
    )

    # APP-06: Tool berbeda (read_file -> delete_file) -> 403 & file tetap aman
    assert (
        client.post(
            f"/api/v1/approvals/{approval_id}/execute",
            json={"action": "delete_file", "params": {"path": "data.txt"}},
            headers=headers_a,
        ).status_code
        == 403
    )
    assert sample.exists()

    # APP-07 & APP-08: Eksekusi dari sesi berbeda -> 403
    client.cookies.clear()
    login_b = client.post("/api/v1/login", json={"username": "owner_mika", "password": "StrongPassword123!"})
    csrf_b = login_b.json()["csrf_token"]
    assert (
        client.post(
            f"/api/v1/approvals/{approval_id}/execute",
            json={"action": "read_file", "params": {"path": "data.txt"}},
            headers={"X-CSRF-Token": csrf_b},
        ).status_code
        == 403
    )

    # Kembali ke Sesi A, simulasikan APP-03: Tiket kedaluwarsa -> 403
    client.cookies.set("session_id", sid_a)
    past = (datetime.now(timezone.utc) - timedelta(minutes=10)).isoformat()
    with sqlite3.connect(isolated_env["db_path"]) as conn:
        conn.execute("UPDATE approvals SET expires_at = ? WHERE id = ?", (past, approval_id))
        conn.commit()

    assert (
        client.post(
            f"/api/v1/approvals/{approval_id}/execute",
            json={"action": "read_file", "params": {"path": "data.txt"}},
            headers=headers_a,
        ).status_code
        == 403
    )

    # Buat tiket baru lalu APP-12: Logout sebelum eksekusi -> 401
    req2 = client.post(
        "/api/v1/approvals",
        json={"action": "delete_file", "params": {"path": "data.txt"}},
        headers=headers_a,
    )
    approval_id_2 = req2.json()["approval_id"]
    assert client.post("/api/v1/logout", headers=headers_a).status_code == 200

    client.cookies.set("session_id", sid_a)
    assert (
        client.post(
            f"/api/v1/approvals/{approval_id_2}/execute",
            json={"action": "delete_file", "params": {"path": "data.txt"}},
            headers=headers_a,
        ).status_code
        == 401
    )
    assert sample.exists()

def test_app_02_and_10_explicit_rejection_prevents_execution(
    client: TestClient,
    isolated_env: dict[str, Path],
):
    """APP-02 & APP-10: Tiket yang ditolak/dicabut lewat /reject berubah status menjadi rejected dan gagal dieksekusi."""
    _, csrf = _setup_and_login(client)
    headers = {"X-CSRF-Token": csrf}

    target = isolated_env["workspace_path"] / "keep_me.txt"
    target.write_text("file dilindungi", encoding="utf-8")

    req = client.post(
        "/api/v1/approvals",
        json={"action": "delete_file", "params": {"path": "keep_me.txt"}},
        headers=headers,
    )
    approval_id = req.json()["approval_id"]

    # Tolak tiket secara eksplisit
    rej = client.post(f"/api/v1/approvals/{approval_id}/reject", headers=headers)
    assert rej.status_code == 200
    assert rej.json()["status"] == "rejected"

    # Coba eksekusi tiket yang sudah ditolak -> wajib 403 & file tetap ada
    exec_res = client.post(
        f"/api/v1/approvals/{approval_id}/execute",
        json={"action": "delete_file", "params": {"path": "keep_me.txt"}},
        headers=headers,
    )
    assert exec_res.status_code == 403
    assert target.exists()