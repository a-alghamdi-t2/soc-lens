from functools import lru_cache

from pydantic import Field, SecretStr
from pydantic_settings import BaseSettings, SettingsConfigDict


class CoreSettings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
        env_ignore_empty=True,
    )

    event_source: str = Field(min_length=1)
    database_url: SecretStr
    database_url_pooled: SecretStr

    groq_api_key: SecretStr | None = None
    groq_model: str = "openai/gpt-oss-120b"
    groq_reasoning_effort: str = Field("high", pattern="^(low|medium|high)$")
    groq_max_completion_tokens: int = Field(16384, ge=1024, le=65536)  # thinking + answer, per request


@lru_cache
def get_settings() -> CoreSettings:
    return CoreSettings()
