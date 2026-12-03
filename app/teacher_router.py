from typing import Literal
from app.core.config import settings

TaskCategory = Literal["coding", "reasoning", "general_free"]

# Allowlist eksplisit: mencegah injeksi nama model sembarang dari prompt/user
TEACHER_ROUTING_TABLE: dict[TaskCategory, str] = {
    "coding": "anthropic/claude-3.5-sonnet",
    "reasoning": "meta-llama/llama-3.3-70b-instruct",
    "general_free": "meta-llama/llama-3.3-70b-instruct:free",
}


def classify_task(prompt: str) -> TaskCategory:
    """Deteksi kategori tugas secara deterministik tanpa memanggil LLM tambahan."""
    text = prompt.lower()

    coding_keywords = ("python", "fastapi", "sql", "bug", "error", "refactor", "function", "kode", "script")
    reasoning_keywords = ("analisis", "bandingkan", "arsitektur", "rancang", "evaluasi", "ringkas dokumen")

    if any(k in text for k in coding_keywords):
        return "coding"
    if any(k in text for k in reasoning_keywords) or len(prompt) > 1500:
        return "reasoning"
    return "general_free"


def select_teacher_model(prompt: str, budget_mode: bool = True) -> str:
    """
    Memilih model guru yang paling sesuai.
    Jika budget_mode=True, semua tugas diarahkan ke tier :free.
    """
    if budget_mode:
        return TEACHER_ROUTING_TABLE["general_free"]

    category = classify_task(prompt)
    return TEACHER_ROUTING_TABLE.get(category, settings.teacher_llm_model)