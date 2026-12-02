import pytest
from fastapi.testclient import TestClient
from app.core.api.v1.approvals import get_workspace_root
from app.core.tools import ToolExecutionError, execute_tool
from app.db.connection import get_db, init_db
from app.main import create_app


def test_tool_sandbox_blocks_path_traversal(tmp_path):
    ws = tmp_path / "workspace"

    # Tulis & baca file normal di dalam sandbox
    res_write = execute_tool("write_file", {"path": "notes/halo.txt", "content": "Halo Mika!"}, workspace_root=ws)
    assert res_write["bytes"] == 10

    res_read = execute_tool("read_file", {"path": "notes/halo.txt"}, workspace_root=ws)
    assert res_read["content"] == "Halo Mika!"

    # Coba kabur dari folder sandbox -> wajib gagal
    with pytest.raises(ToolExecutionError):
        execute_tool("read_file", {"path": "../secret.db"}, workspace_root=ws)

    with pytest.raises(ToolExecutionError):
        execute_tool("delete_file", {"path": "../../windows/system.ini"}, workspace_root=ws)


def test_api_end_to_end_file_lifecycle(tmp_path):
    test_db = tmp_path / "tools_e2e.db"
    test_ws = tmp_path / "ws_e2e"
    init_db(test_db)

    app = create_app()
    app.dependency_overrides[get_db] = lambda: (yield from get_db(test_db))
    app.dependency_overrides[get_workspace_root] = lambda: test_ws
    client = TestClient(app)

    client.post("/api/v1/setup", json={"username": "admin", "password": "SuperSecurePassword123!"})
    login = client.post("/api/v1/login", json={"username": "admin", "password": "SuperSecurePassword123!"})
    headers = {"X-CSRF-Token": login.json()["csrf_token"]}

    # 1. Minta izin tulis file & eksekusi
    req_w = client.post(
        "/api/v1/approvals",
        json={"action": "write_file", "params": {"path": "laporan.txt", "content": "Isi laporan rahasia"}},
        headers=headers,
    )
    assert req_w.status_code == 201
    aid_w = req_w.json()["approval_id"]

    exec_w = client.post(
        f"/api/v1/approvals/{aid_w}/execute",
        json={"action": "write_file", "params": {"path": "laporan.txt", "content": "Isi laporan rahasia"}},
        headers=headers,
    )
    assert exec_w.status_code == 200
    assert (test_ws / "laporan.txt").read_text(encoding="utf-8") == "Isi laporan rahasia"

    # 2. Minta izin hapus file & eksekusi
    req_d = client.post(
        "/api/v1/approvals",
        json={"action": "delete_file", "params": {"path": "laporan.txt"}},
        headers=headers,
    )
    aid_d = req_d.json()["approval_id"]

    exec_d = client.post(
        f"/api/v1/approvals/{aid_d}/execute",
        json={"action": "delete_file", "params": {"path": "laporan.txt"}},
        headers=headers,
    )
    assert exec_d.status_code == 200
    assert not (test_ws / "laporan.txt").exists()