import os
import sys
from pathlib import Path
from typing import Literal
from pydantic import Field, SecretStr, field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict
from app.core.security import secret_fingerprint

FORBIDDEN_SECRET_PLACEHOLDERS = {
    "openrouter_api_key",
    "your_api_key",
    "your-api-key",
    "changeme",
    "change_me",
    "secret",
    "password",
    "replace_me",
    "none",
    "null",
    "test",
    "dummy",
}
MIN_API_KEY_LENGTH = 16


def validate_api_key_strength(raw_key: str) -> str:
    """Validasi bahwa API key eksternal bukan placeholder dan memenuhi panjang minimum."""
    cleaned = raw_key.strip()
    if not cleaned:
        raise ValueError("TEACHER_API_KEY belum dikonfigurasi.")
    if cleaned.lower() in FORBIDDEN_SECRET_PLACEHOLDERS:
        raise ValueError("TEACHER_API_KEY tidak boleh menggunakan nilai placeholder default.")
    if len(cleaned) < MIN_API_KEY_LENGTH:
        raise ValueError(f"TEACHER_API_KEY terlalu pendek (minimal {MIN_API_KEY_LENGTH} karakter).")
    if any(ch.isspace() for ch in cleaned):
        raise ValueError("TEACHER_API_KEY tidak boleh mengandung spasi atau newline.")
    return cleaned


def harden_env_file_permissions(env_path: str | Path = ".env") -> bool:
    """Batasi hak akses file .env lokal ke pemilik saja (0600 pada POSIX)."""
    target = Path(env_path)
    if not target.exists() or not target.is_file():
        return False
    try:
        os.chmod(target, 0o600)
        return True
    except OSError:
        return False


def _is_test_runtime() -> bool:
    active_env = os.getenv("ENV", "").strip().lower()
    mika_env = os.getenv("MIKA_ENV", "").strip().lower()
    return (
        active_env == "test"
        or mika_env == "test"
        or "PYTEST_CURRENT_TEST" in os.environ
        or "pytest" in sys.modules
    )


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=None if _is_test_runtime() else ".env",
        env_file_encoding="utf-8",
        extra="forbid",
    )

    env: Literal["dev", "test", "prod"] = "dev"
    debug: bool = False
    https_enabled: bool = False

    host: str = "127.0.0.1"
    port: int = Field(default=8000, ge=1, le=65535)
    allow_non_localhost_bind_i_understand_the_risk: bool = False

    allowed_hosts: list[str] = ["127.0.0.1", "localhost", "testserver"]
    cors_origins: list[str] = []
    db_path: str = "memory.db"

    local_llm_url: str = "http://127.0.0.1:11434/v1/chat/completions"
    local_llm_model: str = "llama3.2"
    teacher_llm_url: str = "https://openrouter.ai/api/v1/chat/completions"
    teacher_llm_model: str = "meta-llama/llama-3.3-70b-instruct:free"
    teacher_api_key: SecretStr = SecretStr("")

    mika_discord_token: SecretStr = SecretStr("")
    mika_discord_channel_id: int = 0
    mika_discord_owner_id: int = 0

    @field_validator("local_llm_url", "teacher_llm_url")
    @classmethod
    def validate_http_url(cls, value: str) -> str:
        cleaned = value.strip()
        if not cleaned or not (cleaned.startswith("http://") or cleaned.startswith("https://")):
            raise ValueError("URL LLM wajib diisi dan diawali http:// atau https://")
        return cleaned

    @field_validator("local_llm_model", "teacher_llm_model", "db_path")
    @classmethod
    def validate_non_empty(cls, value: str) -> str:
        if not value or not value.strip():
            raise ValueError("Konfigurasi wajib tidak boleh kosong.")
        return value.strip()

    @field_validator("allowed_hosts", "cors_origins")
    @classmethod
    def forbid_wildcards(cls, values: list[str]) -> list[str]:
        cleaned = [item.strip().lower() for item in values if item.strip()]
        if "*" in cleaned:
            raise ValueError("Wildcard '*' dilarang pada allowed_hosts dan cors_origins.")
        return cleaned

    @field_validator("teacher_api_key")
    @classmethod
    def validate_teacher_key_on_load(cls, value: SecretStr) -> SecretStr:
        raw = value.get_secret_value().strip()
        if not raw:
            return SecretStr("")
        if raw.lower() in FORBIDDEN_SECRET_PLACEHOLDERS:
            return SecretStr("")
        validate_api_key_strength(raw)
        return SecretStr(raw)

    @property
    def cookie_secure(self) -> bool:
        """Secure cookie wajib True di prod atau saat HTTPS aktif."""
        return self.env == "prod" or self.https_enabled

    def require_teacher_api_key(self) -> str:
        """Ambil TEACHER_API_KEY yang valid atau gagal secara fail-closed."""
        raw = self.teacher_api_key.get_secret_value()
        return validate_api_key_strength(raw)

    def rotate_teacher_api_key(self, new_api_key: str) -> dict[str, str]:
        """Rotasi TEACHER_API_KEY saat runtime tanpa menyimpan atau mengembalikan nilai secret."""
        validated = validate_api_key_strength(new_api_key)
        old_raw = self.teacher_api_key.get_secret_value()
        if old_raw and validated == old_raw:
            raise ValueError("Kunci baru harus berbeda dari kunci yang sedang aktif.")
        new_fp = secret_fingerprint(validated)
        self.teacher_api_key = SecretStr(validated)
        return {"status": "rotated", "new_fingerprint": new_fp}

    def get_active_secret_values(self) -> list[str]:
        """Kembalikan daftar nilai secret aktif untuk redaksi otomatis di audit/log."""
        secrets_list: list[str] = []
        teacher_val = self.teacher_api_key.get_secret_value().strip()
        if teacher_val:
            secrets_list.append(teacher_val)
        discord_val = self.mika_discord_token.get_secret_value().strip()
        if discord_val:
            secrets_list.append(discord_val)
        return secrets_list

    @model_validator(mode="after")
    def validate_security_invariants(self) -> "Settings":
        localhost_set = {"127.0.0.1", "localhost"}
        if (
            self.host.strip().lower() not in localhost_set
            and not self.allow_non_localhost_bind_i_understand_the_risk
        ):
            raise ValueError(
                f"HOST='{self.host}' ditolak. Hanya 127.0.0.1/localhost yang diizinkan "
                "kecuali flag override diaktifkan secara eksplisit."
            )

        if self.env == "prod":
            if self.debug:
                raise ValueError("DEBUG=True dilarang pada environment 'prod'.")
            if not self.https_enabled:
                raise ValueError("HTTPS_ENABLED=True wajib diaktifkan pada environment 'prod'.")
            if not self.allowed_hosts or set(self.allowed_hosts) <= {"testserver"}:
                raise ValueError("ALLOWED_HOSTS wajib dikonfigurasi secara eksplisit pada 'prod'.")

        if self.env == "test" and self.db_path == "memory.db":
            raise ValueError("ENV=test dilarang menggunakan database default 'memory.db'.")

        return self

    def safe_summary(self) -> dict[str, object]:
        """Ringkasan konfigurasi aman tanpa secret untuk kebutuhan diagnostik/log."""
        return {
            "env": self.env,
            "debug": self.debug,
            "https_enabled": self.https_enabled,
            "cookie_secure": self.cookie_secure,
            "host": self.host,
            "port": self.port,
            "allowed_hosts": self.allowed_hosts,
            "cors_origins": self.cors_origins,
            "db_path": self.db_path,
            "local_llm_model": self.local_llm_model,
            "teacher_llm_model": self.teacher_llm_model,
            "teacher_api_key_configured": bool(self.teacher_api_key.get_secret_value().strip()),
        }


def load_settings(env_file: str | None = ".env") -> Settings:
    """Memuat Settings; saat ENV=test atau pytest otomatis mengabaikan file .env lokal."""
    active_env = os.getenv("ENV", "").strip().lower()
    if active_env == "test":
        os.environ.pop("TEACHER_API_KEY", None)
        return Settings(_env_file=None)
    if _is_test_runtime():
        os.environ.pop("TEACHER_API_KEY", None)
        return Settings(_env_file=None, env="test", db_path="mika_isolated.db")
    return Settings(_env_file=env_file)


settings = load_settings()