import json
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Literal
from app.core.audit import write_audit_event
from app.core.llm import chat_completion
from app.core.permissions import create_approval
from app.core.sanitizer.sanitizer import scan_text

TRAINING_LOG_PATH = Path("logs/training_dataset.jsonl")
ALLOWED_TOOLS = {"write_file", "read_file", "delete_file"}

SYSTEM_PROMPT = """Kamu adalah Mika, asisten AI lokal yang aman, ringkas, dan teliti.
Kamu memiliki akses ke memori pengguna dan tiga sandbox tool:
1. write_file(path, content)
2. read_file(path)
3. delete_file(path)

Aturan penting:
- Jika pengguna hanya mengajak berdiskusi atau bertanya, jawablah langsung dengan bahasa natural.
- Jika pengguna meminta membuat, membaca, atau menghapus file di workspace, balas HANYA dengan satu blok JSON valid tanpa teks tambahan di luar JSON, berformat:
  {"tool": "write_file", "params": {"path": "nama_file.txt", "content": "isi file"}}
- Jangan pernah mengeksekusi perintah di luar daftar tool di atas."""


def _load_active_memories(conn: sqlite3.Connection, limit: int = 15) -> str:
    now_iso = datetime.now(timezone.utc).isoformat()
    rows = conn.execute(
        """SELECT scope, content FROM memory
           WHERE expires_at IS NULL OR expires_at > ?
           ORDER BY id DESC LIMIT ?""",
        (now_iso, limit),
    ).fetchall()
    if not rows:
        return "(Belum ada memori tersimpan)"
    return "\n".join(f"- [{r[0]}] {r[1]}" for r in rows)


def _record_training_sample(
    messages: list[dict[str, str]],
    assistant_reply: str,
    provider: str,
    dataset_path: Path = TRAINING_LOG_PATH,
) -> bool:
    """Simpan contoh percakapan ke format SFT JSONL hanya jika bebas dari secret."""
    if not scan_text(assistant_reply).is_clean:
        return False
    for msg in messages:
        if not scan_text(msg["content"]).is_clean:
            return False

    sample = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "source_provider": provider,
        "messages": [*messages, {"role": "assistant", "content": assistant_reply}],
    }
    dataset_path.parent.mkdir(parents=True, exist_ok=True)
    with dataset_path.open("a", encoding="utf-8") as f:
        f.write(json.dumps(sample, ensure_ascii=False) + "\n")
    return True


def run_agent_turn(
    conn: sqlite3.Connection,
    user_message: str,
    provider: Literal["local", "teacher"] = "local",
    collect_training: bool = False,
    llm_fn: Callable[..., str] = chat_completion,
) -> dict[str, Any]:
    if not scan_text(user_message).is_clean:
        raise ValueError("Pesan ditolak oleh sanitizer karena terdeteksi potensi secret.")

    memory_context = _load_active_memories(conn)
    messages = [
        {"role": "system", "content": f"{SYSTEM_PROMPT}\n\nMemori Aktif:\n{memory_context}"},
        {"role": "user", "content": user_message},
    ]

    raw_reply = llm_fn(messages=messages, provider=provider).strip()

    if collect_training:
        _record_training_sample(messages, raw_reply, provider=provider)

    # Cek apakah LLM mengeluarkan permintaan tool dalam format JSON
    parsed_tool = None
    try:
        cleaned = raw_reply.removeprefix("```json").removeprefix("```").removesuffix("```").strip()
        candidate = json.loads(cleaned)
        if isinstance(candidate, dict) and candidate.get("tool") in ALLOWED_TOOLS:
            parsed_tool = candidate
    except json.JSONDecodeError:
        parsed_tool = None

    if parsed_tool:
        action = parsed_tool["tool"]
        params = parsed_tool.get("params") or {}
        approval_id = create_approval(conn, action, params)
        write_audit_event("agent_approval_created", "pending", {"approval_id": approval_id, "action": action})
        return {
            "type": "approval_required",
            "reply": f"Saya menyiapkan tiket izin untuk menjalankan `{action}`.",
            "approval_id": approval_id,
            "action": action,
            "params": params,
        }

    return {
        "type": "message",
        "reply": raw_reply,
    }