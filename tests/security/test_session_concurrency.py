import sqlite3
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from fastapi import FastAPI
from fastapi.testclient import TestClient
from app.core.session import purge_expired_sessions


def test_session_concurrency_and_parallel_purge(isolated_app: FastAPI, isolated_env: dict[str, Path]):
    """CON-01 s.d. CON-04: Request paralel, login paralel unik, dan purge bersamaan aman bagi SQLite."""
    with TestClient(isolated_app) as setup_client:
        setup_client.post("/api/v1/setup", json={"username": "owner_mika", "password": "StrongPassword123!"})
        res = setup_client.post("/api/v1/login", json={"username": "owner_mika", "password": "StrongPassword123!"})
        sid = setup_client.cookies.get("session_id")
        csrf = res.json()["csrf_token"]

    # CON-01: Beberapa request paralel menggunakan sesi yang sama
    def fetch_profile(_: int) -> int:
        with TestClient(isolated_app) as c:
            c.cookies.set("session_id", sid)
            return c.get("/api/v1/me").status_code

    with ThreadPoolExecutor(max_workers=4) as pool:
        results = list(pool.map(fetch_profile, range(6)))
    assert all(code == 200 for code in results)

    # CON-04: Login paralel menghasilkan session_id yang seluruhnya unik
    def do_login(_: int) -> str:
        with TestClient(isolated_app) as c:
            r = c.post("/api/v1/login", json={"username": "owner_mika", "password": "StrongPassword123!"})
            assert r.status_code == 200
            return c.cookies.get("session_id")

    with ThreadPoolExecutor(max_workers=4) as pool:
        session_ids = list(pool.map(do_login, range(5)))
    assert len(set(session_ids)) == 5

    # CON-02: Logout saat ada request paralel tidak menyebabkan server error (500)
    def race_logout_and_read(idx: int) -> int:
        with TestClient(isolated_app) as c:
            c.cookies.set("session_id", sid)
            if idx == 0:
                return c.post("/api/v1/logout", headers={"X-CSRF-Token": csrf}).status_code
            return c.get("/api/v1/me").status_code

    with ThreadPoolExecutor(max_workers=4) as pool:
        race_codes = list(pool.map(race_logout_and_read, range(4)))
    assert all(code in (200, 401) for code in race_codes)

    # CON-03: Dua proses purge berjalan bersamaan tidak merusak database
    def run_purge(_: int) -> int:
        with sqlite3.connect(isolated_env["db_path"], timeout=10.0) as conn:
            return purge_expired_sessions(conn)

    with ThreadPoolExecutor(max_workers=2) as pool:
        purge_counts = list(pool.map(run_purge, range(2)))
    assert all(count >= 0 for count in purge_counts)