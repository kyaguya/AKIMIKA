import os
from typing import Literal
from pydantic import Field, SecretStr, field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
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

    model_config = SettingsConfigDict(env_file=".env", extra="ignore")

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

    @property
    def cookie_secure(self) -> bool:
        """Secure cookie wajib True di prod atau saat HTTPS aktif."""
        return self.env == "prod" or self.https_enabled

    @model_validator(mode="after")
    def validate_security_invariants(self) -> "Settings":
        # 1. Host binding check
        localhost_set = {"127.0.0.1", "localhost"}
        if (
            self.host.strip().lower() not in localhost_set
            and not self.allow_non_localhost_bind_i_understand_the_risk
        ):
            raise ValueError(
                f"HOST='{self.host}' ditolak. Hanya 127.0.0.1/localhost yang diizinkan "
                "kecuali flag override diaktifkan secara eksplisit."
            )

        # 2. Production invariants
        if self.env == "prod":
            if self.debug:
                raise ValueError("DEBUG=True dilarang pada environment 'prod'.")
            if not self.https_enabled:
                raise ValueError("HTTPS_ENABLED=True wajib diaktifkan pada environment 'prod'.")
            if not self.allowed_hosts or set(self.allowed_hosts) <= {"testserver"}:
                raise ValueError("ALLOWED_HOSTS wajib dikonfigurasi secara eksplisit pada 'prod'.")

        # 3. Test isolation check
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
    """Memuat Settings; saat ENV=test otomatis mengabaikan file .env lokal."""
    active_env = os.getenv("ENV", "").strip().lower()
    if active_env == "test":
        return Settings(_env_file=None)
    return Settings(_env_file=env_file)


settings = load_settings()