# app/core/api/v1/SOC/router.py
import sqlite3
from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field
from app.core.audit import write_audit_event
from app.core.session import require_csrf
from app.SOC.auditor import run_runtime_self_audit
from app.SOC.responder import soc_responder

router = APIRouter(prefix="/soc", tags=["soc"])


class ReleaseActorBody(BaseModel):
    actor_id: str = Field(min_length=1, max_length=128)


class UnlockChannelBody(BaseModel):
    channel: str = Field(min_length=1, max_length=64)


@router.get("/status")
def get_soc_status(session: sqlite3.Row = Depends(require_csrf)):
    """Ambil snapshot status ancaman aktif, karantina, dan hasil self-audit."""
    return {
        "soc": soc_responder.get_status_snapshot(),
        "self_audit": run_runtime_self_audit(),
    }


@router.post("/release-actor")
def release_quarantined_actor(
    body: ReleaseActorBody,
    session: sqlite3.Row = Depends(require_csrf),
):
    """Cabut karantina aktor secara manual setelah tinjauan manusia."""
    released = soc_responder.release_actor(body.actor_id)
    if not released:
        raise HTTPException(status_code=404, detail="Actor tidak sedang dikarantina.")

    write_audit_event(
        "soc.release_actor",
        "executed",
        {"actor_id": body.actor_id},
    )
    return {"status": "released", "actor_id": body.actor_id}


@router.post("/unlock-channel")
def unlock_locked_channel(
    body: UnlockChannelBody,
    session: sqlite3.Row = Depends(require_csrf),
):
    """Buka kembali channel yang terkunci akibat lockdown darurat."""
    unlocked = soc_responder.unlock_channel(body.channel)
    if not unlocked:
        raise HTTPException(status_code=404, detail="Channel tidak dalam status lockdown.")

    write_audit_event(
        "soc.unlock_channel",
        "executed",
        {"channel": body.channel},
    )
    return {"status": "unlocked", "channel": body.channel}