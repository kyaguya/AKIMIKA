from pydantic import model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    host: str = "127.0.0.1"
    port: int = 8000
    env: str = "dev"
    allow_non_localhost_bind_i_understand_the_risk: bool = False

    local_llm_url: str = "http://127.0.0.1:11434/v1/chat/completions"
    local_llm_model: str = "llama3.2"
    teacher_llm_url: str = "https://openrouter.ai/api/v1/chat/completions"
    teacher_llm_model: str = "meta-llama/llama-3.3-70b-instruct:free"
    teacher_api_key: str = ""

    model_config = SettingsConfigDict(env_file=".env", extra="ignore")

    @model_validator(mode="after")
    def validate_localhost_only(self) -> "Settings":
        allowed = {"127.0.0.1", "localhost"}
        if self.host.strip().lower() not in allowed and not self.allow_non_localhost_bind_i_understand_the_risk:
            raise ValueError(
                f"HOST='{self.host}' ditolak. Hanya 127.0.0.1/localhost yang diizinkan "
                "kecuali kamu sadar risikonya dan set flag override."
            )
        return self


settings = Settings()