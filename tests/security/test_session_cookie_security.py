from fastapi.testclient import TestClient


def test_session_cookie_security_attributes_and_url_isolation(client: TestClient):
    """AUTH-06: Verifikasi HttpOnly, SameSite=Strict, penghapusan saat logout, dan anti-URL session."""
    client.post("/api/v1/setup", json={"username": "owner_mika", "password": "StrongPassword123!"})
    login_res = client.post("/api/v1/login", json={"username": "owner_mika", "password": "StrongPassword123!"})
    assert login_res.status_code == 200

    sid = client.cookies.get("session_id")
    csrf = login_res.json()["csrf_token"]
    assert sid is not None

    # 1. Cek header Set-Cookie pada respons login
    set_cookie = login_res.headers.get("set-cookie", "").lower()
    assert "session_id=" in set_cookie
    assert "httponly" in set_cookie
    assert "samesite=strict" in set_cookie

    # 2. Session ID tidak boleh muncul di response body JSON login
    assert sid not in login_res.text

    # 3. Mengirim session_id lewat URL query parameter tanpa cookie tidak boleh mengautentikasi user
    client.cookies.clear()
    assert client.get(f"/api/v1/me?session_id={sid}").status_code == 401

    # 4. Saat logout, cookie dihapus lewat Set-Cookie
    client.cookies.set("session_id", sid)
    logout_res = client.post("/api/v1/logout", headers={"X-CSRF-Token": csrf})
    assert logout_res.status_code == 200
    assert "session_id=" in logout_res.headers.get("set-cookie", "").lower()