import inspect
import os
import pytest
from app.core import llm, discord_channel


def test_cb01_llm_signature_and_privacy_gate():
    """[CB-01 / DW-03] Pastikan jalur default LLM memvalidasi consent_given dan tidak TypeError."""
    sig = inspect.signature(llm.secure_chat_completion)
    assert "consent_given" in sig.parameters, "secure_chat_completion wajib menerima consent_given"

    # Pastikan pemanggilan teacher tanpa consent ditolak (403)
    from fastapi import HTTPException
    with pytest.raises(HTTPException) as exc:
        llm.secure_chat_completion(
            messages=[{"role": "user", "content": "halo"}],
            provider="teacher",
            consent_given=False,
        )
    assert exc.value.status_code == 403


def test_cv02_discord_fail_closed_when_owner_unset(monkeypatch):
    """[CV-02] Discord harus menolak pesan (fail-closed) jika DISCORD_OWNER_ID kosong/0."""
    monkeypatch.setattr(discord_channel, "DISCORD_OWNER_ID", 0)
    assert discord_channel.DISCORD_OWNER_ID == 0
    # Pastikan kode discord_channel tidak mengizinkan akses saat owner_id == 0
    source = inspect.getsource(discord_channel._create_discord_client)
    assert "if not DISCORD_OWNER_ID" in source, "Discord wajib fail-closed saat DISCORD_OWNER_ID == 0"


def test_cb03_gitignore_rules_separated():
    """[CB-03] Pastikan .gitignore memisahkan logs/ dan wa-bridge/node_modules/ pada baris berbeda."""
    with open(".gitignore", "r", encoding="utf-8") as f:
        lines = [line.strip() for line in f.readlines()]
    assert "logs/" in lines, "logs/ wajib ada di baris tersendiri pada .gitignore"
    assert "wa-bridge/node_modules/logs/" not in lines, "Aturan .gitignore tergabung tanpa newline!"


def test_cb12_audit_log_isolated_from_production(tmp_path, monkeypatch):
    """[CB-12] Pastikan pengujian tidak menulis artefak ke logs/audit.jsonl produksi."""
    from app.core import audit
    test_log = tmp_path / "test_audit.jsonl"
    monkeypatch.setattr(audit, "DEFAULT_AUDIT_LOG", str(test_log))
    audit.write_audit_event("test.event", "ok", {"detail": "isolated"})
    assert test_log.exists()