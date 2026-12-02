from pydantic import model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    host: str = "127.0.0.1"
    port: int = 8000
    env: str = "dev"
    allow_non_localhost_bind_i_understand_the_risk: bool = False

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