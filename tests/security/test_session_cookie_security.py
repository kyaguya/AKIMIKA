import logging
from pathlib import Path
import pytest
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


def test_session_id_and_password_never_logged(
    client: TestClient,
    isolated_env: dict[str, Path],
    caplog: pytest.LogCaptureFixture,
):
    """SESSION SECURITY: Memastikan session_id dan password mentah tidak pernah tertulis ke log."""
    raw_password = "SuperSecretPassword987!"
    client.post("/api/v1/setup", json={"username": "owner_mika", "password": raw_password})

    with caplog.at_level(logging.DEBUG):
        login_res = client.post("/api/v1/login", json={"username": "owner_mika", "password": raw_password})
        assert login_res.status_code == 200
        sid = client.cookies.get("session_id")
        csrf = login_res.json()["csrf_token"]
        assert sid is not None

        client.post("/api/v1/logout", headers={"X-CSRF-Token": csrf})

    # 1. Periksa seluruh log runtime yang ditangkap Python logging
    captured_logs = caplog.text
    assert raw_password not in captured_logs
    assert sid not in captured_logs

    # 2. Periksa file audit.jsonl jika file sudah terbentuk
    audit_file = isolated_env["audit_log_path"]
    if audit_file.exists():
        audit_text = audit_file.read_text(encoding="utf-8")
        assert raw_password not in audit_text
        assert sid not in audit_text