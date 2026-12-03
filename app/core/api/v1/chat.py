import sqlite3
from typing import Literal
from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field
from app.core.agent import run_agent_turn
from app.core.session import require_csrf
from app.db.connection import get_db

router = APIRouter(tags=["chat"])


class ChatRequest(BaseModel):
    message: str = Field(..., min_length=1, max_length=4000)
    provider: Literal["local", "teacher"] = "local"
    collect_training: bool = False


@router.post("/chat")
def chat_with_mika(
    payload: ChatRequest,
    session: sqlite3.Row = Depends(require_csrf),
    conn: sqlite3.Connection = Depends(get_db),
):
    session_dict = dict(session) if session else {}
    session_id = str(session_dict.get("session_id") or session_dict.get("id") or "default_session")
    user_id = str(session_dict.get("user_id") or "default_user")
    try:
        return run_agent_turn(
            conn=conn,
            user_message=payload.message,
            user_id=user_id,
            session_id=session_id,
            provider=payload.provider,
            collect_training=payload.collect_training,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except RuntimeError as exc:
        raise HTTPException(status_code=502, detail=str(exc)) from exc