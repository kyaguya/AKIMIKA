import json
import urllib.error
import urllib.request
from typing import Literal
from fastapi import HTTPException, status
from app.core.config import settings


def chat_completion(
    messages: list[dict[str, str]],
    provider: Literal["local", "teacher"] = "local",
    temperature: float = 0.75,
) -> str:
    """Kirim percakapan ke LLM lokal (Ollama) atau teacher API eksternal."""
    if provider == "teacher":
        try:
            api_key = settings.require_teacher_api_key()
        except ValueError as exc:
            raise RuntimeError(str(exc)) from exc
        url = settings.teacher_llm_url
        model = settings.teacher_llm_model
        headers = {
            "Content-Type": "application/json",
            "Authorization": f"Bearer {api_key}",
            "HTTP-Referer": "http://localhost:8000",
            "X-Title": "Mika Companion",
            "User-Agent": "MikaCompanion/1.0",
        }
    else:
        url = settings.local_llm_url
        model = settings.local_llm_model
        headers = {"Content-Type": "application/json"}

    payload = json.dumps({
        "model": model,
        "messages": messages,
        "temperature": temperature,
        "stream": False,
    }).encode("utf-8")

    req = urllib.request.Request(url, data=payload, headers=headers, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=60) as resp:
            body = json.loads(resp.read().decode("utf-8"))
            return body["choices"][0]["message"]["content"]
    except urllib.error.URLError as exc:
        raise RuntimeError(f"Gagal terhubung ke LLM ({provider}): {exc}") from exc


def secure_chat_completion(
    messages: list[dict[str, str]],
    provider: str = "local",
    consent_given: bool = False,
    temperature: float = 0.75
) -> str:
    """
    Wrapper aman untuk chat_completion yang menerapkan Privacy Gate (N-009).
    Mencegah pengiriman memori privat ke Teacher LLM tanpa izin eksplisit.
    """
    if provider not in ("local", "teacher"):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid LLM provider specified."
        )

    if provider == "teacher":
        if not consent_given:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Privacy Gate Blocked: Pengiriman konteks/memori ke Teacher LLM memerlukan consent eksplisit (T-LLM-01)."
            )

    return chat_completion(messages=messages, provider=provider, temperature=temperature)

