import json
import urllib.error
import urllib.request
from typing import Literal
from app.core.config import settings


def chat_completion(
    messages: list[dict[str, str]],
    provider: Literal["local", "teacher"] = "local",
    temperature: float = 0.2,
) -> str:
    """Kirim percakapan ke LLM lokal (Ollama) atau teacher API eksternal."""
    if provider == "teacher":
        if not settings.teacher_api_key:
            raise RuntimeError("TEACHER_API_KEY belum diisi di konfigurasi/.env.")
        url = settings.teacher_llm_url
        model = settings.teacher_llm_model
        headers = {
            "Content-Type": "application/json",
            "Authorization": f"Bearer {settings.teacher_api_key}",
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