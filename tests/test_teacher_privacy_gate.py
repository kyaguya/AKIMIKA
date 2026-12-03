import pytest
from fastapi import HTTPException
from app.core.llm import secure_chat_completion

# Mocking chat_completion agar tidak benar-benar melakukan HTTP request saat dites
def mock_chat_completion(messages, provider="local", temperature=0.2):
    return f"Response from {provider} with {len(messages)} messages."

@pytest.fixture(autouse=True)
def patch_chat_completion(monkeypatch):
    import app.core.llm as llm_module
    monkeypatch.setattr(llm_module, "chat_completion", mock_chat_completion)


def test_t_llm_01_teacher_selected_without_consent():
    """T-LLM-01: Teacher dipilih tanpa consent, harus ditolak dengan 403 Forbidden."""
    messages = [{"role": "user", "content": "Halo, tes memori pribadi."}]
    
    with pytest.raises(HTTPException) as exc_info:
        secure_chat_completion(
            messages=messages,
            provider="teacher",
            consent_given=False
        )
    
    assert exc_info.value.status_code == 403
    assert "Privacy Gate Blocked" in exc_info.value.detail


def test_t_llm_02_teacher_selected_with_consent():
    """T-LLM-02: Consent diberikan, permintaan ke Teacher LLM harus berhasil."""
    messages = [{"role": "user", "content": "Halo, tes dengan izin."}]
    
    response = secure_chat_completion(
        messages=messages,
        provider="teacher",
        consent_given=True
    )
    
    assert "Response from teacher" in response


def test_t_llm_03_local_provider_default_safe():
    """Memastikan provider local tetap berjalan aman tanpa butuh consent khusus."""
    messages = [{"role": "user", "content": "Tes lokal."}]
    
    response = secure_chat_completion(
        messages=messages,
        provider="local",
        consent_given=False
    )
    
    assert "Response from local" in response


def test_t_llm_04_invalid_provider_rejected():
    """Memastikan provider ngawur ditolak dengan 400 Bad Request."""
    messages = [{"role": "user", "content": "Tes invalid."}]
    
    with pytest.raises(HTTPException) as exc_info:
        secure_chat_completion(
            messages=messages,
            provider="unknown_provider",
            consent_given=False
        )
    
    assert exc_info.value.status_code == 400