import os
import tempfile
from pathlib import Path

os.environ.pop("TEACHER_API_KEY", None)

import copy
from collections.abc import Generator
from pathlib import Path
import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
import app.core.agent as agent_module
from app.core.api.v1.approvals import get_audit_log_path, get_workspace_root
from app.core.transport_guard import api_rate_limiter
from app.db.connection import get_db, init_db
from app.main import create_app


class RecordingLLM:
    """Mock LLM provider untuk merekam payload keluar tanpa memanggil API eksternal."""

    def __init__(self) -> None:
        self.received_payloads: list[dict] = []

    def __call__(self, messages: list[dict[str, str]], provider: str = "local") -> str:
        self.received_payloads.append(
            {
                "provider": provider,
                "messages": copy.deepcopy(messages),
            }
        )
        return "Respons mock dari Mika."


@pytest.fixture
def isolated_env(tmp_path: Path) -> dict[str, Path]:
    """Sediakan database SQLite, workspace, dan audit log terisolasi per-test."""
    db_path = tmp_path / "test_mika.db"
    workspace_path = tmp_path / "workspace"
    audit_log_path = tmp_path / "logs" / "audit.jsonl"

    workspace_path.mkdir(parents=True, exist_ok=True)
    audit_log_path.parent.mkdir(parents=True, exist_ok=True)
    init_db(db_path)

    return {
        "db_path": db_path,
        "workspace_path": workspace_path,
        "audit_log_path": audit_log_path,
    }


@pytest.fixture
def recording_llm(monkeypatch: pytest.MonkeyPatch) -> RecordingLLM:
    """Pasang recorder pada batas provider LLM sambil mempertahankan policy dan sanitizer asli."""
    recorder = RecordingLLM()
    monkeypatch.setattr(agent_module, "chat_completion", recorder)
    monkeypatch.setattr(
        agent_module.run_agent_turn,
        "__defaults__",
        ("default_user", "default_session", "local", False, recorder),
    )
    return recorder


@pytest.fixture
def isolated_app(isolated_env: dict[str, Path], recording_llm: RecordingLLM) -> FastAPI:
    """Aplikasi FastAPI Mika aktual dengan seluruh dependency I/O di-override ke direktori sementara."""
    application = create_app(skip_init_db=True)

    def override_get_db():
        yield from get_db(isolated_env["db_path"])

    application.dependency_overrides[get_db] = override_get_db
    application.dependency_overrides[get_workspace_root] = lambda: isolated_env["workspace_path"]
    application.dependency_overrides[get_audit_log_path] = lambda: isolated_env["audit_log_path"]
    return application


@pytest.fixture
def client(isolated_app: FastAPI) -> Generator[TestClient, None, None]:
    """TestClient terisolasi yang aman digunakan oleh seluruh suite pengujian."""
    with TestClient(isolated_app) as test_client:
        yield test_client


@pytest.fixture(autouse=True)
def reset_transport_rate_limiter():
    api_rate_limiter.reset()
    yield
    api_rate_limiter.reset()