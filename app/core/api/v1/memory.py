import sqlite3
from typing import Literal
from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field
from app.core.memory import list_active_memories, save_memory
from app.core.session import get_current_session, require_csrf
from app.db.connection import get_db

router = APIRouter()


class MemoryCreateBody(BaseModel):
    content: str = Field(min_length=1, max_length=10000)
    scope: Literal["short_term", "long_term"] = "short_term"
    ttl_seconds: int = Field(default=3600, ge=1, le=2592000)


@router.post("/memory", status_code=201)
def create_memory_item(
    body: MemoryCreateBody,
    session: sqlite3.Row = Depends(require_csrf),
    conn: sqlite3.Connection = Depends(get_db),
):
    mem_id = save_memory(
        conn=conn,
        content=body.content,
        scope=body.scope,
        ttl_seconds=body.ttl_seconds,
    )
    if mem_id is None:
        raise HTTPException(
            status_code=422,
            detail="Konten ditolak oleh sanitizer karena terdeteksi potensi kredensial atau secret.",
        )
    return {"status": "ok", "id": mem_id}


@router.get("/memory")
def get_memories(
    scope: Literal["short_term", "long_term"] | None = None,
    session: sqlite3.Row = Depends(get_current_session),
    conn: sqlite3.Connection = Depends(get_db),
):
    items = list_active_memories(conn, scope=scope)
    return {"items": items}