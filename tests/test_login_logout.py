import pytest
from fastapi.testclient import TestClient
from app.db.connection import get_db, init_db
from app.main import create_app


@pytest.fixture()
def auth_client(tmp_path):
    test_db = tmp_path / "test_auth.db"
    init_db(test_db)

    app = create_app()

    def override_get_db():
        yield from get_db(test_db)

    app.dependency_overrides[get_db] = override_get_db
    with TestClient(app) as client:
        yield client


def test_setup_runs_only_once(auth_client):
    res1 = auth_client.post("/api/v1/setup", json={"username": "admin", "password": "passwordkuat123"})
    assert res1.status_code == 201

    # Setup kedua kali harus ditolak permanen
    res2 = auth_client.post("/api/v1/setup", json={"username": "hacker", "password": "passwordkuat123"})
    assert res2.status_code == 403


def test_login_and_cookie_flags(auth_client):
    auth_client.post("/api/v1/setup", json={"username": "admin", "password": "passwordkuat123"})

    # Password salah -> 401
    bad = auth_client.post("/api/v1/login", json={"username": "admin", "password": "passwordsalah"})
    assert bad.status_code == 401

    # Password benar -> 200 + Set-Cookie HttpOnly & SameSite=strict
    ok = auth_client.post("/api/v1/login", json={"username": "admin", "password": "passwordkuat123"})
    assert ok.status_code == 200
    assert "csrf_token" in ok.json()

    set_cookie = ok.headers.get("set-cookie", "").lower()
    assert "session_id=" in set_cookie
    assert "httponly" in set_cookie
    assert "samesite=strict" in set_cookie

    # Cek endpoint /me setelah login
    me = auth_client.get("/api/v1/me")
    assert me.status_code == 200
    assert me.json()["username"] == "admin"


def test_rate_limit_blocks_after_5_failures(auth_client):
    auth_client.post("/api/v1/setup", json={"username": "admin", "password": "passwordkuat123"})

    for _ in range(5):
        res = auth_client.post("/api/v1/login", json={"username": "admin", "password": "passwordsalah"})
        assert res.status_code == 401

    # Percobaan ke-6 langsung diblokir (429) meskipun password benar
    blocked = auth_client.post("/api/v1/login", json={"username": "admin", "password": "passwordkuat123"})
    assert blocked.status_code == 429