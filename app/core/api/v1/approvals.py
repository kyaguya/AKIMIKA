import sqlite3
from pathlib import Path
from typing import Any
from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field
from app.core.audit import DEFAULT_AUDIT_LOG, write_audit_event
from app.core.permissions import consume_approval, create_approval, reject_approval
from app.core.session import require_csrf
from app.core.tools import DEFAULT_WORKSPACE, TOOL_REGISTRY, ToolExecutionError, execute_tool
from app.db.connection import get_db

router = APIRouter()


def get_workspace_root() -> Path:
    return DEFAULT_WORKSPACE


def get_audit_log_path() -> Path:
    return DEFAULT_AUDIT_LOG


def _extract_session_identity(session: sqlite3.Row | None) -> tuple[str, str]:
    session_dict = dict(session) if session else {}
    session_id = str(session_dict.get("session_id") or session_dict.get("id") or "default_session")
    user_id = str(session_dict.get("user_id") or "default_user")
    return user_id, session_id


class ApprovalRequestBody(BaseModel):
    action: str = Field(min_length=1, max_length=100)
    params: dict[str, Any] = Field(default_factory=dict)
    ttl_seconds: int = Field(default=300, ge=10, le=3600)


class ApprovalExecuteBody(BaseModel):
    action: str = Field(min_length=1, max_length=100)
    params: dict[str, Any] = Field(default_factory=dict)


@router.post("/approvals", status_code=201)
def request_approval(
    body: ApprovalRequestBody,
    session: sqlite3.Row = Depends(require_csrf),
    conn: sqlite3.Connection = Depends(get_db),
    audit_log: Path = Depends(get_audit_log_path),
):
    user_id, session_id = _extract_session_identity(session)

    if body.action not in TOOL_REGISTRY:
        write_audit_event(
            "approval.request",
            "rejected",
            {"action": body.action, "reason": "unknown_action", "session_id": session_id},
            audit_log,
        )
        raise HTTPException(
            status_code=400,
            detail=f"Action '{body.action}' tidak didukung.",
        )

    approval_id = create_approval(
        conn=conn,
        user_id=user_id,
        session_id=session_id,
        action=body.action,
        params=body.params,
        ttl_seconds=body.ttl_seconds,
    )
    write_audit_event(
        "approval.request",
        "pending",
        {"approval_id": approval_id, "action": body.action, "session_id": session_id},
        audit_log,
    )
    return {"status": "pending", "approval_id": approval_id}


@router.post("/approvals/{approval_id}/execute")
def execute_approved_action(
    approval_id: str,
    body: ApprovalExecuteBody,
    session: sqlite3.Row = Depends(require_csrf),
    conn: sqlite3.Connection = Depends(get_db),
    workspace_root: Path = Depends(get_workspace_root),
    audit_log: Path = Depends(get_audit_log_path),
):
    user_id, session_id = _extract_session_identity(session)

    # Validasi consume approval dengan menyertakan session binding & parameter integrity
    if not consume_approval(
        conn=conn,
        approval_id=approval_id,
        user_id=user_id,
        session_id=session_id,
        action=body.action,
        params=body.params,
    ):
        write_audit_event(
            "approval.execute",
            "denied",
            {"approval_id": approval_id, "action": body.action, "session_id": session_id},
            audit_log,
        )
        raise HTTPException(
            status_code=403,
            detail="Persetujuan tidak valid, kedaluwarsa, parameter berubah, atau dicoba dari sesi lain.",
        )

    try:
        result = execute_tool(body.action, body.params, workspace_root=workspace_root)
    except ToolExecutionError as exc:
        write_audit_event(
            "approval.execute",
            "error",
            {"approval_id": approval_id, "action": body.action, "error": str(exc), "session_id": session_id},
            audit_log,
        )
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except Exception as exc:
        # N-015: Fallback error handling aman tanpa membocorkan stack trace internal ke client
        write_audit_event(
            "approval.execute",
            "error",
            {
                "approval_id": approval_id,
                "action": body.action,
                "error_type": type(exc).__name__,
                "session_id": session_id,
            },
            audit_log,
        )
        raise HTTPException(status_code=500, detail="Terjadi kesalahan internal saat mengeksekusi tool.") from exc

    write_audit_event(
        "approval.execute",
        "executed",
        {"approval_id": approval_id, "action": body.action, "session_id": session_id},
        audit_log,
    )
    return {
        "status": "executed",
        "approval_id": approval_id,
        "action": body.action,
        "result": result,
    }


@router.post("/approvals/{approval_id}/reject")
def reject_pending_action(
    approval_id: str,
    session: sqlite3.Row = Depends(require_csrf),
    conn: sqlite3.Connection = Depends(get_db),
    audit_log: Path = Depends(get_audit_log_path),
):
    user_id, session_id = _extract_session_identity(session)

    if not reject_approval(
        conn=conn,
        approval_id=approval_id,
        user_id=user_id,
        session_id=session_id,
    ):
        write_audit_event(
            "approval.reject",
            "denied",
            {"approval_id": approval_id, "session_id": session_id},
            audit_log,
        )
        raise HTTPException(
            status_code=403,
            detail="Tiket tidak ditemukan, sudah diproses, atau milik sesi lain.",
        )

    write_audit_event(
        "approval.reject",
        "rejected",
        {"approval_id": approval_id, "session_id": session_id},
        audit_log,
    )
    return {"status": "rejected", "approval_id": approval_id}