import json
import pytest
from fastapi.testclient import TestClient
from pydantic import ValidationError
from app.core import config as config_module
from app.core.config import Settings, load_settings
from app.main import app


def test_cfg_01_invalid_environment_rejected():
    """CFG-01: Environment di luar ('dev', 'test', 'prod') harus ditolak."""
    with pytest.raises(ValidationError):
        Settings(_env_file=None, env="staging_invalid")


def test_cfg_02_secret_not_exposed_in_repr_or_summary():
    """CFG-02 & CFG-09: SecretStr dan safe_summary() tidak membocorkan API key asli."""
    secret_val = "sk-or-v1-supersecret-token-999"
    cfg = Settings(_env_file=None, env="dev", teacher_api_key=secret_val)
    assert secret_val not in repr(cfg)
    assert secret_val not in str(cfg)
    summary_str = json.dumps(cfg.safe_summary())
    assert secret_val not in summary_str
    assert cfg.safe_summary()["teacher_api_key_configured"] is True


def test_cfg_03_missing_or_invalid_critical_config_rejected():
    """CFG-03: URL LLM kosong/bukan HTTP(S) atau DB_PATH kosong harus ditolak."""
    with pytest.raises(ValidationError):
        Settings(_env_file=None, local_llm_url="ftp://invalid-scheme")
    with pytest.raises(ValidationError):
        Settings(_env_file=None, teacher_llm_url="")
    with pytest.raises(ValidationError):
        Settings(_env_file=None, db_path="   ")


def test_cfg_04_debug_mode_forbidden_in_prod():
    """CFG-04: DEBUG=True di environment prod wajib ditolak saat startup."""
    with pytest.raises(ValidationError):
        Settings(
            _env_file=None,
            env="prod",
            debug=True,
            https_enabled=True,
            allowed_hosts=["mika.local"],
        )


def test_cfg_05_cors_wildcard_rejected():
    """CFG-05: Wildcard '*' pada cors_origins dan allowed_hosts ditolak."""
    with pytest.raises(ValidationError):
        Settings(_env_file=None, cors_origins=["*"])
    with pytest.raises(ValidationError):
        Settings(_env_file=None, allowed_hosts=["*"])


def test_cfg_06_host_validation_blocks_unlisted_host(monkeypatch):
    """CFG-06: HostGuard menolak request dengan Host header di luar allowlist."""
    monkeypatch.setattr(config_module.settings, "allowed_hosts", ["127.0.0.1", "localhost"])
    evil_client = TestClient(app, base_url="http://evil.attacker.local")
    res_blocked = evil_client.get("/api/v1/health")
    assert res_blocked.status_code == 403

    valid_client = TestClient(app, base_url="http://127.0.0.1")
    res_allowed = valid_client.get("/api/v1/health")
    assert res_allowed.status_code == 200


def test_cfg_07_cookie_secure_flag_follows_environment_and_transport():
    """CFG-07: Secure cookie False di dev HTTP, namun wajib True di prod/HTTPS."""
    dev_cfg = Settings(_env_file=None, env="dev", https_enabled=False)
    assert dev_cfg.cookie_secure is False

    https_dev_cfg = Settings(_env_file=None, env="dev", https_enabled=True)
    assert https_dev_cfg.cookie_secure is True

    prod_cfg = Settings(
        _env_file=None,
        env="prod",
        debug=False,
        https_enabled=True,
        allowed_hosts=["mika.internal"],
    )
    assert prod_cfg.cookie_secure is True


def test_cfg_08_startup_validation_blocks_insecure_prod_or_bind():
    """CFG-08: Prod tanpa HTTPS atau bind non-localhost tanpa override ditolak."""
    with pytest.raises(ValidationError):
        Settings(
            _env_file=None,
            env="prod",
            https_enabled=False,
            allowed_hosts=["mika.internal"],
        )
    with pytest.raises(ValidationError):
        Settings(_env_file=None, env="dev", host="0.0.0.0")


def test_cfg_10_test_environment_isolated_from_dotenv_and_default_db(tmp_path, monkeypatch):
    """CFG-10: ENV=test mengabaikan .env lokal dan menolak memory.db default."""
    fake_env = tmp_path / ".env"
    fake_env.write_text('TEACHER_API_KEY="leaked-dev-key"\nDB_PATH="memory.db"\n', encoding="utf-8")
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("ENV", "test")

    # Tanpa DB_PATH khusus test -> ditolak agar tidak menyentuh memory.db
    with pytest.raises(ValidationError):
        load_settings()

    # Dengan DB_PATH terisolasi -> .env lokal tetap diabaikan
    test_db = str(tmp_path / "test_isolated.db")
    monkeypatch.setenv("DB_PATH", test_db)
    cfg = load_settings()
    assert cfg.env == "test"
    assert cfg.db_path == test_db
    assert cfg.teacher_api_key.get_secret_value() == ""