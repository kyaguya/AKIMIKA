from fastapi.testclient import TestClient
from app.db.connection import get_db, init_db
from app.main import create_app


def test_full_security_and_api_flow(tmp_path):
    test_db = tmp_path / "e2e_mika.db"
    init_db(test_db)

    app = create_app()

    # Arahkan semua endpoint FastAPI agar memakai database sementara (test_db)
    def override_get_db():
        yield from get_db(test_db)

    app.dependency_overrides[get_db] = override_get_db
    client = TestClient(app)

    # 1. Setup akun awal & Login
    setup_res = client.post(
        "/api/v1/setup",
        json={"username": "admin", "password": "SuperSecurePassword123!"},
    )
    assert setup_res.status_code in (200, 201)

    login_res = client.post(
        "/api/v1/login",
        json={"username": "admin", "password": "SuperSecurePassword123!"},
    )
    assert login_res.status_code == 200
    csrf_token = login_res.json()["csrf_token"]
    headers = {"X-CSRF-Token": csrf_token}

    # 2. Cek proteksi CSRF: POST tanpa X-CSRF-Token wajib ditolak (403)
    no_csrf = client.post("/api/v1/memory", json={"content": "Catatan tanpa CSRF", "scope": "short_term"})
    assert no_csrf.status_code == 403

    # 3. Simpan memori bersih -> wajib berhasil (201)
    clean_mem = client.post(
        "/api/v1/memory",
        json={"content": "Jadwal belajar Python setiap malam.", "scope": "long_term"},
        headers=headers,
    )
    assert clean_mem.status_code == 201

    # 4. Simpan memori berisi secret -> wajib ditolak sanitizer (422)
    dirty_mem = client.post(
        "/api/v1/memory",
        json={"content": "Simpan key AKIAIOSFODNN7EXAMPLE ini", "scope": "long_term"},
        headers=headers,
    )
    assert dirty_mem.status_code == 422

    # 5. Ambil daftar memori aktif -> hanya 1 memori bersih yang tersimpan
    list_mem = client.get("/api/v1/memory")
    assert list_mem.status_code == 200
    items = list_mem.json()["items"]
    assert len(items) == 1
    assert "Jadwal belajar Python" in items[0]["content"]

    # 6. Minta tiket persetujuan (Approval)
    req_app = client.post(
        "/api/v1/approvals",
        json={"action": "delete_file", "params": {"path": "temp/notes.txt"}},
        headers=headers,
    )
    assert req_app.status_code == 201
    approval_id = req_app.json()["approval_id"]

    # 7. Coba manipulasi parameter saat eksekusi -> wajib ditolak (403)
    tampered = client.post(
        f"/api/v1/approvals/{approval_id}/execute",
        json={"action": "delete_file", "params": {"path": "system/important.db"}},
        headers=headers,
    )
    assert tampered.status_code == 403

    # 8. Eksekusi dengan parameter asli -> wajib berhasil (200)
    exec_ok = client.post(
        f"/api/v1/approvals/{approval_id}/execute",
        json={"action": "delete_file", "params": {"path": "temp/notes.txt"}},
        headers=headers,
    )
    assert exec_ok.status_code == 200
    assert exec_ok.json()["status"] == "executed"

    # 9. Replay eksekusi dengan tiket yang sama -> wajib ditolak (403)
    replay = client.post(
        f"/api/v1/approvals/{approval_id}/execute",
        json={"action": "delete_file", "params": {"path": "temp/notes.txt"}},
        headers=headers,
    )
    assert replay.status_code == 403