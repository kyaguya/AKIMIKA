import sqlite3
from typing import Any
from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field
from app.core.discord_channel import send_discord_notification, send_discord_nudge
from app.core.session import require_csrf

router = APIRouter(prefix="/discord", tags=["discord"])


class DiscordSendCardRequest(BaseModel):
    card: dict[str, Any]
    text: str | None = Field(default=None, max_length=1000)


@router.post("/send-card")
async def api_discord_send_card(
    payload: DiscordSendCardRequest,
    session: sqlite3.Row = Depends(require_csrf),
):
    try:
        return await send_discord_notification(text=payload.text, card=payload.card)
    except (ValueError, RuntimeError) as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.post("/nudge")
async def api_discord_nudge(
    session: sqlite3.Row = Depends(require_csrf),
):
    try:
        d = dict(session) if session else {}
        uid = str(d.get("user_id") or "default_user")
        return await send_discord_nudge(user_id=uid)
    except (ValueError, RuntimeError) as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
