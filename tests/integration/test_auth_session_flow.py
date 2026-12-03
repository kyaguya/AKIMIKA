import sqlite3
from datetime import datetime, timedelta, timezone
from pathlib import Path
from fastapi.testclient import TestClient
from app.core.session import SESSION_TTL_SECONDS, purge_expired_sessions


def _setup_and_login(client: TestClient, username: str = "owner_mika", password: str = "StrongPassword123!") -> dict:
    setup_res = client.post("/api/v1/setup", json={"username": username, "password": password})
    assert setup_res.status_code in (200, 201)

    login_res = client.post("/api/v1/login", json={"username": username, "password": password})
    assert login_res.status_code == 200
    return {
        "login_response": login_res,
        "csrf_token": login_res.json()["csrf_token"],
        "session_id": client.cookies.get("session_id"),
    }


# ============================================================
# AUTH-01 s.d. AUTH-06 — AUTHENTICATION & COOKIE SECURITY
# ============================================================

def test_auth_flow_credentials_and_anti_enumeration(client: TestClient):
    """AUTH-01 s.d. AUTH-04: Login valid, password salah, user tak dikenal, dan format invalid."""
    auth_data = _setup_and_login(client)
    assert auth_data["session_id"] is not None
    assert auth_data["csrf_token"]

    # AUTH-06: Verifikasi atribut keamanan cookie sesi pada respons HTTP aktual
    set_cookie_header = auth_data["login_response"].headers.get("set-cookie", "").lower()
    assert "session_id=" in set_cookie_header
    assert "httponly" in set_cookie_header
    assert "samesite=strict" in set_cookie_header

    # AUTH-02: Password salah
    wrong_pw = client.post("/api/v1/login", json={"username": "owner_mika", "password": "WrongPassword999!"})
    assert wrong_pw.status_code == 401

    # AUTH-03: Username tidak dikenal -> pesan error wajib identik dengan password salah (anti-enumeration)
    unknown_user = client.post("/api/v1/login", json={"username": "ghost_user", "password": "WrongPassword999!"})
    assert unknown_user.status_code == 401
    assert wrong_pw.json()["detail"] == unknown_user.json()["detail"]

    # AUTH-04: Password kosong / terlalu pendek -> ditolak validasi Pydantic (422)
    invalid_fmt = client.post("/api/v1/login", json={"username": "owner_mika", "password": ""})
    assert invalid_fmt.status_code == 422


def test_auth_05_rate_limiting_lockout(client: TestClient):
    """AUTH-05: Percobaan login gagal berulang memicu rate limit (HTTP 429)."""
    client.post("/api/v1/setup", json={"username": "owner_mika", "password": "StrongPassword123!"})

    statuses = []
    for _ in range(10):
        res = client.post("/api/v1/login", json={"username": "owner_mika", "password": "WrongPassword!"})
        statuses.append(res.status_code)
        if res.status_code == 429:
            break

    assert 429 in statuses


# ============================================================
# SES-01 s.d. SES-10 — SESSION LIFECYCLE & EXPIRATION
# ============================================================

def test_session_lifecycle_logout_and_isolation(client: TestClient):
    """SES-01 s.d. SES-04, SES-07, SES-08, SES-10: Validasi sesi, logout, dan isolasi multi-sesi."""
    # SES-02: Request tanpa cookie -> 401
    assert client.get("/api/v1/me").status_code == 401

    # SES-03: Cookie acak / tidak dikenal -> 401
    client.cookies.set("session_id", "forged-unknown-session-token")
    assert client.get("/api/v1/me").status_code == 401
    client.cookies.clear()

    # Sesi A login
    sess_a = _setup_and_login(client)
    sid_a = sess_a["session_id"]
    csrf_a = sess_a["csrf_token"]

    # SES-04: Cookie valid -> 200
    me_res = client.get("/api/v1/me")
    assert me_res.status_code == 200
    assert me_res.json()["username"] == "owner_mika"

    # Buat Sesi B untuk user yang sama -> SES-01: Session ID harus unik
    client.cookies.clear()
    login_b = client.post("/api/v1/login", json={"username": "owner_mika", "password": "StrongPassword123!"})
    assert login_b.status_code == 200
    sid_b = client.cookies.get("session_id")
    assert sid_b is not None
    assert sid_b != sid_a

    # SES-07 & SES-08: Logout Sesi A -> Sesi A ditolak (401), tetapi Sesi B tetap aktif (SES-10)
    client.cookies.set("session_id", sid_a)
    logout_res = client.post("/api/v1/logout", headers={"X-CSRF-Token": csrf_a})
    assert logout_res.status_code == 200

    # Pakai cookie Sesi A setelah logout -> wajib ditolak 401
    client.cookies.set("session_id", sid_a)
    assert client.get("/api/v1/me").status_code == 401

    # Pakai cookie Sesi B -> tetap sah (200)
    client.cookies.set("session_id", sid_b)
    assert client.get("/api/v1/me").status_code == 200


def test_session_expiration_and_ttl_tampering(client: TestClient, isolated_env: dict[str, Path]):
    """SES-05, SES-06, SES-09: Kedaluwarsa sesi, anti-manipulasi TTL via query, dan purge."""
    sess = _setup_and_login(client)
    sid = sess["session_id"]

    # Mundurkan created_at di database agar melewati SESSION_TTL_SECONDS
    expired_time = (datetime.now(timezone.utc) - timedelta(seconds=SESSION_TTL_SECONDS + 60)).isoformat()
    with sqlite3.connect(isolated_env["db_path"]) as conn:
        conn.execute("UPDATE sessions SET created_at = ? WHERE id = ?", (expired_time, sid))
        conn.commit()

    # SES-06: Mengirim parameter ttl_seconds di query tidak boleh memperpanjang sesi
    res = client.get("/api/v1/me?ttl_seconds=999999")
    # SES-05: Sesi kedaluwarsa wajib ditolak (401)
    assert res.status_code == 401

    # SES-09: Purge sesi kedaluwarsa membersihkan sisa sesi yang sudah lewat TTL
    with sqlite3.connect(isolated_env["db_path"]) as conn:
        # Insert satu sesi kedaluwarsa lain untuk diuji purge
        conn.execute(
            "INSERT INTO sessions (id, user_id, csrf_token, created_at) VALUES (?, ?, ?, ?)",
            ("expired-sid-999", 1, "csrf-999", expired_time),
        )
        conn.commit()
        deleted_count = purge_expired_sessions(conn)
        assert deleted_count >= 1


# ============================================================
# CSRF-01 s.d. CSRF-05 — CROSS-SITE REQUEST FORGERY PROTECTION
# ============================================================

def test_csrf_protection_across_sessions(client: TestClient):
    """CSRF-01 s.d. CSRF-05: Validasi token CSRF, isolasi antar sesi, dan endpoint GET."""
    sess_a = _setup_and_login(client)
    sid_a = sess_a["session_id"]
    csrf_a = sess_a["csrf_token"]

    # Login Sesi B
    client.cookies.clear()
    login_b = client.post("/api/v1/login", json={"username": "owner_mika", "password": "StrongPassword123!"})
    sid_b = client.cookies.get("session_id")
    csrf_b = login_b.json()["csrf_token"]

    # Kembali gunakan cookie Sesi A
    client.cookies.set("session_id", sid_a)

    # CSRF-05: GET read-only tidak membutuhkan CSRF token
    assert client.get("/api/v1/memory").status_code == 200

    # CSRF-01: POST tanpa CSRF token -> 403
    assert client.post("/api/v1/memory", json={"content": "Test 1", "scope": "short_term"}).status_code == 403

    # CSRF-02: POST dengan token palsu -> 403
    assert (
        client.post(
            "/api/v1/memory",
            json={"content": "Test 2", "scope": "short_term"},
            headers={"X-CSRF-Token": "invalid-csrf-token"},
        ).status_code
        == 403
    )

    # CSRF-04: Token milik Sesi B digunakan pada Sesi A -> 403
    assert (
        client.post(
            "/api/v1/memory",
            json={"content": "Test 3", "scope": "short_term"},
            headers={"X-CSRF-Token": csrf_b},
        ).status_code
        == 403
    )

    # CSRF-03: POST dengan token sah milik Sesi A -> 201
    assert (
        client.post(
            "/api/v1/memory",
            json={"content": "Catatan valid dengan CSRF", "scope": "short_term"},
            headers={"X-CSRF-Token": csrf_a},
        ).status_code
        == 201
    )