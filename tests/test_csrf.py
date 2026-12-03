import pytest
import secrets
from fastapi.testclient import TestClient
from app.core.security import constant_time_equals
from app.db.connection import get_db, init_db
from app.main import create_app

def generate_csrf_token() -> str:
    return secrets.token_urlsafe(32)

def validate_csrf_token(token_from_request: str, token_in_session: str) -> bool:
    return constant_time_equals(token_from_request, token_in_session)

@pytest.fixture()
def auth_client(tmp_path):
    test_db = tmp_path / "test_csrf.db"
    init_db(test_db)

    app = create_app()

    def override_get_db():
        yield from get_db(test_db)

    app.dependency_overrides[get_db] = override_get_db
    with TestClient(app) as client:
        yield client


def test_logout_requires_valid_csrf_token(auth_client):
    auth_client.post("/api/v1/setup", json={"username": "admin", "password": "passwordkuat123"})
    login_res = auth_client.post("/api/v1/login", json={"username": "admin", "password": "passwordkuat123"})
    csrf_token = login_res.json()["csrf_token"]

    # Tanpa header X-CSRF-Token -> ditolak 403
    no_csrf = auth_client.post("/api/v1/logout")
    assert no_csrf.status_code == 403

    # Dengan X-CSRF-Token salah -> ditolak 403
    wrong_csrf = auth_client.post("/api/v1/logout", headers={"X-CSRF-Token": "token-ngawur"})
    assert wrong_csrf.status_code == 403

    # Dengan X-CSRF-Token benar -> sukses 200
    valid_logout = auth_client.post("/api/v1/logout", headers={"X-CSRF-Token": csrf_token})
    assert valid_logout.status_code == 200

    # Setelah logout, akses /me harus kembali ditolak 401
    after_me = auth_client.get("/api/v1/me")
    assert after_me.status_code == 401