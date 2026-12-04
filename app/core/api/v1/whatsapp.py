import hmac
import sqlite3
from typing import Any
from fastapi import APIRouter, Depends, Header, HTTPException
from pydantic import BaseModel, Field
from app.core.session import require_csrf
from app.core.whatsapp import (
    WA_BRIDGE_TOKEN,
    compose_proactive_message,
    format_card_for_whatsapp,
    handle_incoming_whatsapp,
    send_whatsapp_message,
)
from app.db.connection import get_db

router = APIRouter(prefix="/whatsapp", tags=["whatsapp"])


class WaSendCardRequest(BaseModel):
    card: dict[str, Any]
    to_jid: str | None = Field(default=None, max_length=80)


class WaIncomingRequest(BaseModel):
    sender_jid: str = Field(..., min_length=4, max_length=80)
    text: str = Field(..., min_length=1, max_length=4000)


class WaNudgeRequest(BaseModel):
    to_jid: str | None = Field(default=None, max_length=80)


@router.post("/send-card")
def api_wa_send_card(
    payload: WaSendCardRequest,
    session: sqlite3.Row = Depends(require_csrf),
):
    try:
        msg = format_card_for_whatsapp(payload.card)
        res = send_whatsapp_message(msg, to_jid=payload.to_jid)
        return {"sent": True, "bridge": res}
    except (ValueError, RuntimeError) as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.post("/nudge")
def api_wa_nudge(
    payload: WaNudgeRequest,
    session: sqlite3.Row = Depends(require_csrf),
    conn: sqlite3.Connection = Depends(get_db),
):
    """Kirim sapaan proaktif ('Mika iseng') ke WhatsApp sekarang."""
    try:
        d = dict(session) if session else {}
        uid = str(d.get("user_id") or "default_user")
        msg = compose_proactive_message(conn, user_id=uid)
        res = send_whatsapp_message(msg, to_jid=payload.to_jid)
        return {"sent": True, "message": msg, "bridge": res}
    except (ValueError, RuntimeError) as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.post("/incoming")
def api_wa_incoming(
    payload: WaIncomingRequest,
    x_bridge_token: str = Header(default=""),
    conn: sqlite3.Connection = Depends(get_db),
):
    if not hmac.compare_digest(x_bridge_token, WA_BRIDGE_TOKEN):
        raise HTTPException(status_code=401, detail="Invalid WA bridge token.")
    reply = handle_incoming_whatsapp(conn, sender_jid=payload.sender_jid, text=payload.text)
    return {"reply": reply}
