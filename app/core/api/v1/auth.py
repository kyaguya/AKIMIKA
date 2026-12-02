from fastapi import APIRouter, HTTPException, Response, Depends
from pydantic import BaseModel
from app.core.security import hash_password, verify_password
from app.core.rate_limit import record_attempt, is_locked_out
from app.core.csrf import generate_csrf_token
import secrets, sqlite3

router = APIRouter()

class LoginBody(BaseModel):
    username: str
    password: str

@router.post("/login")
def login(body: LoginBody, response: Response, conn: sqlite3.Connection = Depends(...)):
    if is_locked_out(conn, body.username):
        # Pesan generik -- jangan beri tahu detail kenapa
        raise HTTPException(status_code=429, detail="Terlalu banyak percobaan. Coba lagi nanti.")

    row = conn.execute(
        "SELECT id, password_hash FROM users WHERE username = ?", (body.username,)
    ).fetchone()

    # PENTING: pesan error SAMA baik user tidak ada maupun password salah
    if row is None or not verify_password(body.password, row["password_hash"]):
        record_attempt(conn, body.username, success=False)
        raise HTTPException(status_code=401, detail="Username atau password salah.")

    record_attempt(conn, body.username, success=True)

    # Session baru: regenerasi ID setiap login (cegah session fixation)
    session_id = secrets.token_urlsafe(32)
    csrf_token = generate_csrf_token()
    conn.execute(
        "INSERT INTO sessions (id, user_id, csrf_token, created_at) VALUES (?, ?, ?, datetime('now'))",
        (session_id, row["id"], csrf_token),
    )
    conn.commit()

    response.set_cookie(
        key="session_id", value=session_id,
        httponly=True, samesite="strict",
        # secure=True butuh HTTPS -- di localhost HTTP, ini trade-off yang
        # HARUS kamu dokumentasikan sendiri di ADR (lihat Bagian 5)
        secure=False,
    )
    return {"status": "ok", "csrf_token": csrf_token}
