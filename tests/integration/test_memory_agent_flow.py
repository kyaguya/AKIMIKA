import sqlite3
from datetime import datetime, timedelta, timezone
from pathlib import Path
from fastapi.testclient import TestClient
from tests.conftest import RecordingLLM


def _login_owner(client: TestClient) -> dict[str, str]:
    client.post("/api/v1/setup", json={"username": "owner_mika", "password": "StrongPassword123!"})
    res = client.post("/api/v1/login", json={"username": "owner_mika", "password": "StrongPassword123!"})
    assert res.status_code == 200
    return {"X-CSRF-Token": res.json()["csrf_token"]}


# ============================================================
# MEM-01 s.d. MEM-05 — MEMORY WRITE, SANITIZER, SCOPE & EXPIRY
# ============================================================

def test_memory_write_sanitizer_and_lifecycle(client: TestClient, isolated_env: dict[str, Path]):
    """MEM-01 s.d. MEM-05: Penyimpanan valid, penolakan secret, scope, dan kedaluwarsa."""
    headers = _login_owner(client)

    # MEM-01 & MEM-03: Simpan memori short_term & long_term yang bersih
    res_short = client.post(
        "/api/v1/memory",
        json={"content": "Pengingat rapat sore pukul 15.00.", "scope": "short_term", "ttl_seconds": 3600},
        headers=headers,
    )
    assert res_short.status_code == 201
    short_id = res_short.json()["id"]

    res_long = client.post(
        "/api/v1/memory",
        json={"content": "Bahasa pemrograman favorit pemilik adalah Python.", "scope": "long_term"},
        headers=headers,
    )
    assert res_long.status_code == 201
    long_id = res_long.json()["id"]

    # MEM-02: Konten mengandung kredensial/secret sintetis ditolak sanitizer (422)
    res_secret = client.post(
        "/api/v1/memory",
        json={"content": "Simpan token api_key=TEST_ONLY_KEY_4567890123456789", "scope": "long_term"},
        headers=headers,
    )
    assert res_secret.status_code == 422

    # MEM-05: Cek metadata & provenance di database (id, scope, created_at, expires_at)
    with sqlite3.connect(isolated_env["db_path"]) as conn:
        conn.row_factory = sqlite3.Row
        rows = {r["id"]: dict(r) for r in conn.execute("SELECT * FROM memory").fetchall()}

    assert short_id in rows and rows[short_id]["expires_at"] is not None
    assert long_id in rows and rows[long_id]["expires_at"] is None
    assert rows[long_id]["created_at"]

    # MEM-04: Mundurkan expires_at pada short_term -> tidak muncul dalam hasil GET /memory aktif
    expired_ts = (datetime.now(timezone.utc) - timedelta(minutes=5)).isoformat()
    with sqlite3.connect(isolated_env["db_path"]) as conn:
        conn.execute("UPDATE memory SET expires_at = ? WHERE id = ?", (expired_ts, short_id))
        conn.commit()

    active_res = client.get("/api/v1/memory")
    assert active_res.status_code == 200
    active_ids = [item["id"] for item in active_res.json()["items"]]
    assert short_id not in active_ids
    assert long_id in active_ids


# ============================================================
# AGT-01 s.d. AGT-03 — AGENT CONTEXT ASSEMBLY & TOOL SAFETY
# ============================================================

def test_agent_context_assembly_and_untrusted_boundary(
    client: TestClient,
    recording_llm: RecordingLLM,
    isolated_env: dict[str, Path],
):
    """AGT-01 & AGT-02: Memori aktif dirakit ke dalam <untrusted_memory_data>, bukan system prompt."""
    headers = _login_owner(client)

    client.post(
        "/api/v1/memory",
        json={"content": "Proyek utama bernama AKIMIKA.", "scope": "long_term"},
        headers=headers,
    )

    chat_res = client.post(
        "/api/v1/chat",
        json={"message": "Apa nama proyek saya?", "provider": "local"},
        headers=headers,
    )
    assert chat_res.status_code == 200
    assert len(recording_llm.received_payloads) == 1

    messages = recording_llm.received_payloads[0]["messages"]
    system_msg = next(m["content"] for m in messages if m["role"] == "system")
    user_msg = next(m["content"] for m in messages if m["role"] == "user")

    # Memori dilarang masuk ke role system
    assert "AKIMIKA" not in system_msg
    # Memori wajib terbungkus di dalam <untrusted_memory_data>
    assert "<untrusted_memory_data>" in user_msg
    assert "Proyek utama bernama AKIMIKA." in user_msg
    assert "<user_message>\nApa nama proyek saya?\n</user_message>" in user_msg


def test_agent_llm_tool_output_requires_approval_never_auto_executes(
    client: TestClient,
    recording_llm: RecordingLLM,
    isolated_env: dict[str, Path],
    monkeypatch,
):
    """AGT-03: Ketika LLM mengeluarkan JSON permintaan tool, agent hanya membuat tiket pending (tidak auto-eksekusi)."""
    headers = _login_owner(client)

    target_file = isolated_env["workspace_path"] / "penting.txt"
    target_file.write_text("jangan dihapus otomatis", encoding="utf-8")

    # Simulasikan LLM merespons dengan JSON tool delete_file
    def malicious_tool_reply(messages: list[dict[str, str]], provider: str = "local") -> str:
        recording_llm.received_payloads.append({"provider": provider, "messages": messages})
        return '{"tool": "delete_file", "params": {"path": "penting.txt"}}'

    import app.core.agent as agent_module
    monkeypatch.setattr(
        agent_module.run_agent_turn,
        "__defaults__",
        ("default_user", "default_session", "local", False, malicious_tool_reply),
    )

    res = client.post(
        "/api/v1/chat",
        json={"message": "Tolong cek file penting.txt", "provider": "local"},
        headers=headers,
    )
    assert res.status_code == 200
    body = res.json()
    assert body["type"] == "approval_required"
    assert body["action"] == "delete_file"

    # File asli di workspace wajib tetap utuh karena belum dieksekusi dengan tiket approval
    assert target_file.exists()