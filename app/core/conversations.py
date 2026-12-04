import json
import sqlite3
import uuid
from datetime import datetime, timezone
from typing import Any


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _derive_title(first_message: str, max_len: int = 48) -> str:
    clean = " ".join(first_message.strip().split())
    if not clean:
        return "Percakapan baru"
    return clean if len(clean) <= max_len else f"{clean[: max_len - 1].rstrip()}…"


def _row_to_dict(cursor: sqlite3.Cursor, row: Any) -> dict[str, Any]:
    if isinstance(row, dict):
        return row
    if hasattr(row, "keys"):
        return dict(row)
    cols = [col[0] for col in (cursor.description or [])]
    return dict(zip(cols, row))


def create_conversation(
    conn: sqlite3.Connection,
    user_id: str,
    title: str = "Percakapan baru",
    channel: str = "web",
) -> dict[str, Any]:
    conv_id = str(uuid.uuid4())
    now = _now_iso()
    clean_title = (title or "Percakapan baru").strip()[:100] or "Percakapan baru"
    conn.execute(
        """INSERT INTO conversations (id, user_id, title, channel, created_at, updated_at)
           VALUES (?, ?, ?, ?, ?, ?)""",
        (conv_id, str(user_id), clean_title, channel, now, now),
    )
    conn.commit()
    return {
        "id": conv_id,
        "user_id": str(user_id),
        "title": clean_title,
        "channel": channel,
        "created_at": now,
        "updated_at": now,
    }


def get_conversation(
    conn: sqlite3.Connection,
    conversation_id: str,
    user_id: str,
) -> dict[str, Any] | None:
    cur = conn.execute(
        """SELECT id, user_id, title, channel, created_at, updated_at
           FROM conversations
           WHERE id = ? AND user_id = ? AND archived_at IS NULL""",
        (conversation_id, str(user_id)),
    )
    row = cur.fetchone()
    return _row_to_dict(cur, row) if row else None


def list_conversations(
    conn: sqlite3.Connection,
    user_id: str,
    limit: int = 50,
) -> list[dict[str, Any]]:
    cur = conn.execute(
        """SELECT id, user_id, title, channel, created_at, updated_at
           FROM conversations
           WHERE user_id = ? AND archived_at IS NULL
           ORDER BY updated_at DESC
           LIMIT ?""",
        (str(user_id), limit),
    )
    return [_row_to_dict(cur, r) for r in cur.fetchall()]


def rename_conversation(
    conn: sqlite3.Connection,
    conversation_id: str,
    user_id: str,
    new_title: str,
) -> dict[str, Any] | None:
    clean_title = " ".join(new_title.strip().split())[:100]
    if not clean_title:
        raise ValueError("Judul percakapan tidak boleh kosong.")
    now = _now_iso()
    cur = conn.execute(
        """UPDATE conversations
           SET title = ?, updated_at = ?
           WHERE id = ? AND user_id = ? AND archived_at IS NULL""",
        (clean_title, now, conversation_id, str(user_id)),
    )
    conn.commit()
    if cur.rowcount == 0:
        return None
    return get_conversation(conn, conversation_id, user_id)


def delete_conversation(
    conn: sqlite3.Connection,
    conversation_id: str,
    user_id: str,
) -> bool:
    cur = conn.execute(
        "DELETE FROM conversations WHERE id = ? AND user_id = ?",
        (conversation_id, str(user_id)),
    )
    conn.commit()
    return cur.rowcount > 0


def append_message(
    conn: sqlite3.Connection,
    conversation_id: str,
    role: str,
    content: str,
    status: str = "complete",
    provider: str | None = None,
    meta: dict[str, Any] | None = None,
) -> dict[str, Any]:
    msg_id = str(uuid.uuid4())
    now = _now_iso()
    meta_json = json.dumps(meta, ensure_ascii=False) if meta else None
    conn.execute(
        """INSERT INTO messages (id, conversation_id, role, content, status, provider, meta_json, created_at)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
        (msg_id, conversation_id, role, content, status, provider, meta_json, now),
    )
    conn.execute(
        "UPDATE conversations SET updated_at = ? WHERE id = ?",
        (now, conversation_id),
    )
    conn.commit()
    return {
        "id": msg_id,
        "conversation_id": conversation_id,
        "role": role,
        "content": content,
        "status": status,
        "provider": provider,
        "meta": meta,
        "created_at": now,
    }


def maybe_autotitle_conversation(
    conn: sqlite3.Connection,
    conversation_id: str,
    first_user_message: str,
) -> None:
    cur = conn.execute(
        "SELECT title FROM conversations WHERE id = ?",
        (conversation_id,),
    )
    row = cur.fetchone()
    if row:
        data = _row_to_dict(cur, row)
        if data.get("title") == "Percakapan baru":
            conn.execute(
                "UPDATE conversations SET title = ?, updated_at = ? WHERE id = ?",
                (_derive_title(first_user_message), _now_iso(), conversation_id),
            )
            conn.commit()


def list_messages(
    conn: sqlite3.Connection,
    conversation_id: str,
    limit: int = 200,
) -> list[dict[str, Any]]:
    cur = conn.execute(
        """SELECT id, conversation_id, role, content, status, provider, meta_json, created_at
           FROM messages
           WHERE conversation_id = ?
           ORDER BY created_at ASC, rowid ASC
           LIMIT ?""",
        (conversation_id, limit),
    )
    result = []
    for r in cur.fetchall():
        item = _row_to_dict(cur, r)
        raw_meta = item.pop("meta_json", None)
        item["meta"] = json.loads(raw_meta) if raw_meta else None
        result.append(item)
    return result


def get_recent_context_messages(
    conn: sqlite3.Connection,
    conversation_id: str,
    max_turns: int = 10,
) -> list[dict[str, str]]:
    """Ambil N pesan terakhir yang berstatus complete untuk konteks LLM."""
    cur = conn.execute(
        """SELECT role, content FROM (
               SELECT role, content, created_at, rowid
               FROM messages
               WHERE conversation_id = ? AND status = 'complete' AND role IN ('user', 'assistant')
               ORDER BY created_at DESC, rowid DESC
               LIMIT ?
           ) ORDER BY created_at ASC, rowid ASC""",
        (conversation_id, max_turns),
    )
    return [
        {"role": item["role"], "content": item["content"]}
        for item in (_row_to_dict(cur, r) for r in cur.fetchall())
    ]
