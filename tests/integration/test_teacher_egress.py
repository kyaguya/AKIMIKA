import io
import json
import sqlite3
import urllib.error
import urllib.request
from pathlib import Path
import pytest
from fastapi import HTTPException
from fastapi.testclient import TestClient
import app.core.agent as agent_module
from app.core.llm import chat_completion, secure_chat_completion
from tests.conftest import RecordingLLM


def _login_owner(client: TestClient) -> dict[str, str]:
    client.post("/api/v1/setup", json={"username": "owner_mika", "password": "StrongPassword123!"})
    res = client.post("/api/v1/login", json={"username": "owner_mika", "password": "StrongPassword123!"})
    assert res.status_code == 200
    return {"X-CSRF-Token": res.json()["csrf_token"]}


# ============================================================
# LLM-01 s.d. LLM-03 & LLM-05 — EGRESS, SECRETS & FAIL-CLOSED
# ============================================================

@pytest.mark.parametrize(
    "secret_payload",
    [
        "password=TEST_ONLY_SECRET_1234567890",
        "api_key=TEST_ONLY_KEY_4567890123456789",
        "token=TEST_ONLY_TOKEN_7890123456789012",
    ],
)
def test_llm_02_secret_blocked_before_reaching_provider(
    client: TestClient,
    recording_llm: RecordingLLM,
    secret_payload: str,
):
    """LLM-02: Secret sintetis terdeteksi sanitizer sebelum provider dipanggil."""
    headers = _login_owner(client)

    res = client.post(
        "/api/v1/chat",
        json={"message": f"Tolong proses kredensial ini: {secret_payload}", "provider": "teacher"},
        headers=headers,
    )
    assert res.status_code == 400
    assert recording_llm.received_payloads == []


def test_llm_01_and_05_privacy_gate_fail_closed_and_training_minimization(
    client: TestClient,
    recording_llm: RecordingLLM,
    isolated_env: dict[str, Path],
    monkeypatch: pytest.MonkeyPatch,
):
    """LLM-01 & LLM-05: Privacy gate menolak teacher tanpa consent, dan dataset training bebas system prompt/memori."""
    # 1. LLM-05: Fail-closed pada secure_chat_completion jika consent_given=False atau provider tidak valid
    with pytest.raises(HTTPException) as exc_no_consent:
        secure_chat_completion(
            messages=[{"role": "user", "content": "Halo"}],
            provider="teacher",
            consent_given=False,
        )
    assert exc_no_consent.value.status_code == 403

    with pytest.raises(HTTPException) as exc_bad_provider:
        secure_chat_completion(
            messages=[{"role": "user", "content": "Halo"}],
            provider="unknown_external_api",
            consent_given=True,
        )
    assert exc_bad_provider.value.status_code == 400

    # 2. LLM-01: Saat collect_training=True, memori privat & SYSTEM_PROMPT asli tidak bocor ke JSONL
    training_file = isolated_env["audit_log_path"].parent / "training_dataset.jsonl"
    monkeypatch.setattr(agent_module, "TRAINING_LOG_PATH", training_file)
    monkeypatch.setattr(agent_module._record_training_sample, "__defaults__", (training_file,))

    headers = _login_owner(client)
    client.post(
        "/api/v1/memory",
        json={"content": "RAHASIA_MEMORI_PRIVAT_PEMILIK_999", "scope": "long_term"},
        headers=headers,
    )

    chat_res = client.post(
        "/api/v1/chat",
        json={"message": "Jelaskan konsep encapsulation secara singkat.", "provider": "local", "collect_training": True},
        headers=headers,
    )
    assert chat_res.status_code == 200
    assert training_file.exists()

    saved_record = json.loads(training_file.read_text(encoding="utf-8").strip().splitlines()[-1])
    serialized = json.dumps(saved_record)
    assert "RAHASIA_MEMORI_PRIVAT_PEMILIK_999" not in serialized
    assert "<untrusted_memory_data>" not in serialized
    assert "write_file(path, content)" not in serialized

    # 2. LLM-01: Saat collect_training=True, memori privat & SYSTEM_PROMPT asli tidak bocor ke JSONL
    training_file = isolated_env["audit_log_path"].parent / "training_dataset.jsonl"
    monkeypatch.setattr(agent_module, "TRAINING_LOG_PATH", training_file)

    headers = _login_owner(client)
    client.post(
        "/api/v1/memory",
        json={"content": "RAHASIA_MEMORI_PRIVAT_PEMILIK_999", "scope": "long_term"},
        headers=headers,
    )

    chat_res = client.post(
        "/api/v1/chat",
        json={"message": "Jelaskan konsep encapsulation secara singkat.", "provider": "local", "collect_training": True},
        headers=headers,
    )
    assert chat_res.status_code == 200
    assert training_file.exists()

    saved_record = json.loads(training_file.read_text(encoding="utf-8").strip().splitlines()[-1])
    serialized = json.dumps(saved_record)
    assert "RAHASIA_MEMORI_PRIVAT_PEMILIK_999" not in serialized
    assert "<untrusted_memory_data>" not in serialized
    assert "write_file(path, content)" not in serialized


# ============================================================
# LLM-04 — PROVIDER FAILURE RESILIENCE
# ============================================================

@pytest.mark.parametrize(
    "failure_mode",
    ["timeout", "connection_error", "http_500", "invalid_json"],
)
def test_llm_04_provider_failure_preserves_state_and_handles_errors(
    isolated_env: dict[str, Path],
    monkeypatch: pytest.MonkeyPatch,
    failure_mode: str,
):
    """LLM-04: Timeout, connection error, HTTP 5xx, atau JSON rusak dari provider tidak merusak DB/state."""
    def failing_urlopen(req, timeout=60):
        if failure_mode == "timeout":
            raise TimeoutError("Read timed out")
        if failure_mode == "connection_error":
            raise urllib.error.URLError("Connection refused")
        if failure_mode == "http_500":
            raise urllib.error.HTTPError(
                url=req.full_url,
                code=500,
                msg="Internal Server Error",
                hdrs=None,
                fp=io.BytesIO(b"upstream crash"),
            )
        # invalid_json
        return io.BytesIO(b"not-a-valid-json-response")

    monkeypatch.setattr(urllib.request, "urlopen", failing_urlopen)

    with pytest.raises((RuntimeError, TimeoutError, json.JSONDecodeError)):
        chat_completion(messages=[{"role": "user", "content": "Tes koneksi"}], provider="local")

    # Pastikan database tetap utuh & tabel masih dapat diakses tanpa korupsi
    with sqlite3.connect(isolated_env["db_path"]) as conn:
        mem_count = conn.execute("SELECT COUNT(*) FROM memory").fetchone()[0]
        sess_count = conn.execute("SELECT COUNT(*) FROM sessions").fetchone()[0]
    assert mem_count == 0
    assert sess_count == 0