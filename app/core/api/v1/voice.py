import sqlite3
from fastapi import APIRouter, Depends, HTTPException
from fastapi.responses import Response
from pydantic import BaseModel, Field
from app.core.session import require_csrf
from app.core.voice import DEFAULT_VOICE, build_stage_response, synthesize_speech_mp3
from app.db.connection import get_db

router = APIRouter(prefix="/voice", tags=["voice"])


class SpeakRequest(BaseModel):
    text: str = Field(..., min_length=1, max_length=1000)
    voice: str | None = Field(default=None, max_length=64)
    lang: str = Field(default="auto", max_length=16)


class StageInteractRequest(BaseModel):
    message: str = Field(..., min_length=1, max_length=4000)
    conversation_id: str | None = Field(default=None, max_length=64)
    provider: str = Field(default="local", max_length=32)
    mode: str = Field(default="manual", max_length=32)
    collect_training: bool = False


def _user_id(session: sqlite3.Row) -> str:
    d = dict(session) if session else {}
    return str(d.get("user_id") or "default_user")


@router.post("/speak")
async def api_voice_speak(
    payload: SpeakRequest,
    session: sqlite3.Row = Depends(require_csrf),
):
    try:
        audio_bytes = await synthesize_speech_mp3(payload.text, voice=payload.voice, lang=payload.lang)
        return Response(content=audio_bytes, media_type="audio/mpeg")
    except Exception as exc:
        raise HTTPException(status_code=503, detail=f"TTS tidak tersedia: {exc}") from exc


@router.post("/interact")
def api_stage_interact(
    payload: StageInteractRequest,
    session: sqlite3.Row = Depends(require_csrf),
    conn: sqlite3.Connection = Depends(get_db),
):
    try:
        return build_stage_response(
            conn=conn,
            user_id=_user_id(session),
            message=payload.message,
            conversation_id=payload.conversation_id,
            provider=payload.provider,
            mode=payload.mode,
            collect_training=payload.collect_training,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

