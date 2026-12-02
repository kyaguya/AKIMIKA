import sqlite3
from pathlib import Path
from typing import Any
from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field
from app.core.permissions import consume_approval, create_approval
from app.core.session import require_csrf
from app.core.tools import DEFAULT_WORKSPACE, TOOL_REGISTRY, ToolExecutionError, execute_tool
from app.db.connection import get_db

router = APIRouter()


def get_workspace_root() -> Path:
    return DEFAULT_WORKSPACE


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
):
    if body.action not in TOOL_REGISTRY:
        raise HTTPException(
            status_code=400,
            detail=f"Action '{body.action}' tidak didukung.",
        )

    approval_id = create_approval(
        conn=conn,
        action=body.action,
        params=body.params,
        ttl_seconds=body.ttl_seconds,
    )
    return {"status": "pending", "approval_id": approval_id}


@router.post("/approvals/{approval_id}/execute")
def execute_approved_action(
    approval_id: str,
    body: ApprovalExecuteBody,
    session: sqlite3.Row = Depends(require_csrf),
    conn: sqlite3.Connection = Depends(get_db),
    workspace_root: Path = Depends(get_workspace_root),
):
    if not consume_approval(conn, approval_id, body.action, body.params):
        raise HTTPException(
            status_code=403,
            detail="Persetujuan tidak valid, kedaluwarsa, parameter berubah, atau sudah digunakan.",
        )

    try:
        result = execute_tool(body.action, body.params, workspace_root=workspace_root)
    except ToolExecutionError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    return {
        "status": "executed",
        "approval_id": approval_id,
        "action": body.action,
        "result": result,
    }