import sqlite3
from typing import Literal
from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field
from app.core.agent import run_agent_turn
from app.core.conversations import (
    create_conversation,
    delete_conversation,
    get_conversation,
    list_conversations,
    list_messages,
    rename_conversation,
)
from app.core.session import get_current_session, require_csrf
from app.db.connection import get_db

router = APIRouter(tags=["chat"])


class ChatRequest(BaseModel):
    message: str = Field(..., min_length=1, max_length=4000)
    conversation_id: str | None = Field(default=None, max_length=64)
    provider: Literal["local", "teacher"] = "local"
    mode: Literal["manual", "accept_edits", "plan", "auto"] = "manual"
    collect_training: bool = False


class ConversationCreateRequest(BaseModel):
    title: str = Field(default="Percakapan baru", max_length=100)


class ConversationRenameRequest(BaseModel):
    title: str = Field(..., min_length=1, max_length=100)


def _extract_ids(session: sqlite3.Row) -> tuple[str, str]:
    session_dict = dict(session) if session else {}
    session_id = str(session_dict.get("session_id") or session_dict.get("id") or "default_session")
    user_id = str(session_dict.get("user_id") or "default_user")
    return user_id, session_id


@router.post("/chat")
def chat_with_mika(
    payload: ChatRequest,
    session: sqlite3.Row = Depends(require_csrf),
    conn: sqlite3.Connection = Depends(get_db),
):
    user_id, session_id = _extract_ids(session)
    try:
        return run_agent_turn(
            conn=conn,
            user_message=payload.message,
            user_id=user_id,
            session_id=session_id,
            provider=payload.provider,
            mode=payload.mode,
            collect_training=payload.collect_training,
            conversation_id=payload.conversation_id,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except RuntimeError as exc:
        raise HTTPException(status_code=502, detail=str(exc)) from exc


@router.get("/conversations")
def api_list_conversations(
    session: sqlite3.Row = Depends(get_current_session),
    conn: sqlite3.Connection = Depends(get_db),
):
    user_id, _ = _extract_ids(session)
    return {"conversations": list_conversations(conn, user_id=user_id)}


@router.post("/conversations")
def api_create_conversation(
    payload: ConversationCreateRequest,
    session: sqlite3.Row = Depends(require_csrf),
    conn: sqlite3.Connection = Depends(get_db),
):
    user_id, _ = _extract_ids(session)
    return create_conversation(conn, user_id=user_id, title=payload.title, channel="web")


@router.get("/conversations/{conversation_id}")
def api_get_conversation(
    conversation_id: str,
    session: sqlite3.Row = Depends(get_current_session),
    conn: sqlite3.Connection = Depends(get_db),
):
    user_id, _ = _extract_ids(session)
    conv = get_conversation(conn, conversation_id=conversation_id, user_id=user_id)
    if not conv:
        raise HTTPException(status_code=404, detail="Percakapan tidak ditemukan.")
    return {
        "conversation": conv,
        "messages": list_messages(conn, conversation_id=conversation_id),
    }


@router.patch("/conversations/{conversation_id}")
def api_rename_conversation(
    conversation_id: str,
    payload: ConversationRenameRequest,
    session: sqlite3.Row = Depends(require_csrf),
    conn: sqlite3.Connection = Depends(get_db),
):
    user_id, _ = _extract_ids(session)
    try:
        updated = rename_conversation(
            conn, conversation_id=conversation_id, user_id=user_id, new_title=payload.title
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    if not updated:
        raise HTTPException(status_code=404, detail="Percakapan tidak ditemukan.")
    return updated


@router.delete("/conversations/{conversation_id}")
def api_delete_conversation(
    conversation_id: str,
    session: sqlite3.Row = Depends(require_csrf),
    conn: sqlite3.Connection = Depends(get_db),
):
    user_id, _ = _extract_ids(session)
    deleted = delete_conversation(conn, conversation_id=conversation_id, user_id=user_id)
    if not deleted:
        raise HTTPException(status_code=404, detail="Percakapan tidak ditemukan.")
    return {"deleted": True, "id": conversation_id}
