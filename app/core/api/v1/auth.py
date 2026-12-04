import sqlite3
from datetime import datetime, timezone
from fastapi import APIRouter, Depends, HTTPException, Response
from pydantic import BaseModel, Field
from app.core.config import settings
from app.core.rate_limit import is_locked_out, record_attempt
from app.core.security import hash_password, verify_password
from app.core.session import create_session, delete_session, get_current_session, require_csrf
from app.db.connection import get_db

router = APIRouter()


class AuthBody(BaseModel):
    username: str = Field(min_length=3, max_length=50)
    password: str = Field(min_length=8, max_length=128)


@router.post("/setup", status_code=201)
def setup_owner(body: AuthBody, conn: sqlite3.Connection = Depends(get_db)):
    # Atomic lock: hanya berhasil jika locked masih 0
    cursor = conn.execute("UPDATE setup_state SET locked = 1 WHERE id = 1 AND locked = 0")
    if cursor.rowcount != 1:
        conn.rollback()
        raise HTTPException(status_code=403, detail="Setup sudah terkunci permanen.")

    hashed = hash_password(body.password)
    now = datetime.now(timezone.utc).isoformat()
    conn.execute(
        "INSERT INTO users (username, password_hash, created_at) VALUES (?, ?, ?)",
        (body.username, hashed, now),
    )
    conn.commit()
    return {"status": "ok", "message": "Akun pemilik berhasil dibuat dan setup dikunci."}


@router.post("/login")
def login(body: AuthBody, response: Response, conn: sqlite3.Connection = Depends(get_db)):
    if is_locked_out(conn, body.username):
        raise HTTPException(status_code=429, detail="Terlalu banyak percobaan. Coba lagi nanti.")

    row = conn.execute(
        "SELECT id, password_hash FROM users WHERE username = ?",
        (body.username,),
    ).fetchone()

    if row is None or not verify_password(body.password, row["password_hash"]):
        record_attempt(conn, body.username, success=False)
        raise HTTPException(status_code=401, detail="Username atau password salah.")

    record_attempt(conn, body.username, success=True)
    session_id, csrf_token = create_session(conn, row["id"])

    response.set_cookie(
        key="session_id",
        value=session_id,
        path="/",
        httponly=True,
        samesite="strict",
        secure=settings.cookie_secure,  # Localhost HTTP (akan didokumentasikan di ADR)
    )
    return {"status": "ok", "csrf_token": csrf_token}


@router.post("/logout")
def logout(
    response: Response,
    session: sqlite3.Row = Depends(require_csrf),
    conn: sqlite3.Connection = Depends(get_db),
):
    delete_session(conn, session["id"])
    response.delete_cookie(
        key="session_id",
        path="/",
        httponly=True,
        samesite="strict",
        secure=settings.cookie_secure,
    )
    return {"status": "ok"}


@router.get("/me")
def get_me(
    session: sqlite3.Row = Depends(get_current_session),
    conn: sqlite3.Connection = Depends(get_db),
):
    user = conn.execute(
        "SELECT id, username, created_at FROM users WHERE id = ?",
        (session["user_id"],),
    ).fetchone()

    if user is None:
        raise HTTPException(status_code=401, detail="Sesi tidak valid atau user tidak ditemukan.")
    
    return {
        "id": user["id"],
        "username": user["username"],
        "csrf_token": session["csrf_token"],
    }