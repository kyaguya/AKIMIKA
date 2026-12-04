import sqlite3
from typing import Literal
from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field
from app.core.audit import write_audit_event
from app.core.session import get_current_session, require_csrf
from app.core.tracker import (
    create_task,
    delete_task,
    delete_transaction,
    get_finance_summary,
    list_tasks,
    record_transaction,
    generate_daily_briefing,
    generate_daily_briefing,
    update_task_status,
)
from app.db.connection import get_db

router = APIRouter(tags=["tracker"])


class TaskCreateRequest(BaseModel):
    title: str = Field(..., min_length=1, max_length=200)
    description: str | None = Field(default=None, max_length=1000)
    course: str | None = Field(default=None, max_length=80)
    priority: Literal["low", "normal", "high", "urgent"] = "normal"
    due_at: str | None = Field(default=None, max_length=64)


class TaskStatusRequest(BaseModel):
    status: Literal["pending", "in_progress", "done", "cancelled"]


class TransactionCreateRequest(BaseModel):
    transaction_type: Literal["income", "expense"]
    amount: int = Field(..., gt=0)
    category: str = Field(default="Umum", max_length=50)
    note: str | None = Field(default=None, max_length=300)
    occurred_at: str | None = Field(default=None, max_length=64)


def _user_id(session: sqlite3.Row) -> str:
    d = dict(session) if session else {}
    return str(d.get("user_id") or "default_user")


@router.get("/tasks")
def api_list_tasks(
    status: str | None = None,
    session: sqlite3.Row = Depends(get_current_session),
    conn: sqlite3.Connection = Depends(get_db),
):
    return {"items": list_tasks(conn, user_id=_user_id(session), status=status)}


@router.post("/tasks", status_code=201)
def api_create_task(
    payload: TaskCreateRequest,
    session: sqlite3.Row = Depends(require_csrf),
    conn: sqlite3.Connection = Depends(get_db),
):
    uid = _user_id(session)
    try:
        task = create_task(
            conn=conn,
            user_id=uid,
            title=payload.title,
            description=payload.description,
            course=payload.course,
            priority=payload.priority,
            due_at=payload.due_at,
        )
        write_audit_event("tracker.task_create", "created", {"task_id": task["id"], "user_id": uid})
        return task
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.patch("/tasks/{task_id}")
def api_update_task(
    task_id: str,
    payload: TaskStatusRequest,
    session: sqlite3.Row = Depends(require_csrf),
    conn: sqlite3.Connection = Depends(get_db),
):
    uid = _user_id(session)
    updated = update_task_status(conn, user_id=uid, task_id=task_id, status=payload.status)
    if not updated:
        raise HTTPException(status_code=404, detail="Tugas tidak ditemukan.")
    write_audit_event("tracker.task_status", "updated", {"task_id": task_id, "status": payload.status})
    return updated


@router.delete("/tasks/{task_id}")
def api_delete_task(
    task_id: str,
    session: sqlite3.Row = Depends(require_csrf),
    conn: sqlite3.Connection = Depends(get_db),
):
    uid = _user_id(session)
    if not delete_task(conn, user_id=uid, task_id=task_id):
        raise HTTPException(status_code=404, detail="Tugas tidak ditemukan.")
    write_audit_event("tracker.task_delete", "deleted", {"task_id": task_id})
    return {"deleted": True, "id": task_id}


@router.get("/finance")
def api_get_finance(
    session: sqlite3.Row = Depends(get_current_session),
    conn: sqlite3.Connection = Depends(get_db),
):
    return get_finance_summary(conn, user_id=_user_id(session))


@router.post("/finance", status_code=201)
def api_create_transaction(
    payload: TransactionCreateRequest,
    session: sqlite3.Row = Depends(require_csrf),
    conn: sqlite3.Connection = Depends(get_db),
):
    uid = _user_id(session)
    try:
        tx = record_transaction(
            conn=conn,
            user_id=uid,
            transaction_type=payload.transaction_type,
            amount=payload.amount,
            category=payload.category,
            note=payload.note,
            occurred_at=payload.occurred_at,
        )
        write_audit_event(
            "tracker.finance_record",
            "created",
            {"tx_id": tx["id"], "type": payload.transaction_type, "amount": payload.amount},
        )
        return tx
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.delete("/finance/{tx_id}")
def api_delete_transaction(
    tx_id: str,
    session: sqlite3.Row = Depends(require_csrf),
    conn: sqlite3.Connection = Depends(get_db),
):
    uid = _user_id(session)
    if not delete_transaction(conn, user_id=uid, tx_id=tx_id):
        raise HTTPException(status_code=404, detail="Transaksi tidak ditemukan.")
    write_audit_event("tracker.finance_delete", "deleted", {"tx_id": tx_id})
    return {"deleted": True, "id": tx_id}

@router.get("/briefing")
def api_daily_briefing(
    session: sqlite3.Row = Depends(get_current_session),
    conn: sqlite3.Connection = Depends(get_db),
):
    return generate_daily_briefing(conn, user_id=_user_id(session))

@router.get("/briefing")
def api_daily_briefing(
    session: sqlite3.Row = Depends(get_current_session),
    conn: sqlite3.Connection = Depends(get_db),
):
    return generate_daily_briefing(conn, user_id=_user_id(session))
