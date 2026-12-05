from functools import lru_cache

from pydantic import Field, SecretStr
from pydantic_settings import BaseSettings, SettingsConfigDict


class KasperskySettings(BaseSettings):
    """Connection to one KSC server (.env). Empty username = log in as the current Windows
    account (NTLM), as the lab scripts do on KSC-SRV."""

    model_config = SettingsConfigDict(
        env_file=".env", env_file_encoding="utf-8", extra="ignore", env_ignore_empty=True,
        env_prefix="KASPERSKY_",
    )

    # The prefix is added to each field name to find its .env line:
    # api_url -> KASPERSKY_API_URL, instance -> KASPERSKY_INSTANCE, and so on.
    # No defaults for the address and certificate: a missing line is an error,
    # never a silent connection to some other server.
    api_url: str = Field(min_length=1)
    instance: str = Field(min_length=1)  # our name for this server, e.g. ksc-lab; never change it
    username: str | None = None
    password: SecretStr | None = None
    cert_path: str = Field(min_length=1)


@lru_cache
def get_kaspersky_settings() -> KasperskySettings:
    return KasperskySettings()
