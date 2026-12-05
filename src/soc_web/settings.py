"""Web app connections from .env: the address people open, the first admin, and the mail server.
Behaviour that people change on the settings page lives in the database, not here."""

from functools import lru_cache
from urllib.parse import urlsplit

from pydantic import Field, SecretStr
from pydantic_settings import BaseSettings, SettingsConfigDict


class WebSettings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
        env_ignore_empty=True,
    )

    # The address people type in the browser; used in email links. https:// makes the cookie Secure.
    # A path in it is where the app lives behind a reverse proxy: https://ds.t2.sa/soclens -> /soclens.
    web_public_url: str = "http://localhost:8000"

    # The first admin: used once, only while there is no admin yet. Stored hashed; change it in the app.
    web_admin_email: str | None = None
    web_admin_password: SecretStr | None = None

    # Mail server for invites and alerts. Without SMTP_HOST, the app shows the link to copy instead.
    smtp_host: str | None = None
    smtp_port: int = 587
    smtp_security: str = Field("starttls", pattern="^(starttls|ssl|none)$")
    smtp_username: str | None = None
    smtp_password: SecretStr | None = None
    smtp_from: str | None = None  # e.g. soc-lens <soc-lens@company.com>

    @property
    def public_url(self) -> str:
        """WEB_PUBLIC_URL without a trailing slash, to build links: public_url + "/incidents"."""
        return self.web_public_url.rstrip("/")

    @property
    def base_path(self) -> str:
        """The path the app lives under ("" at the root of the domain, "/soclens" behind a proxy)."""
        return urlsplit(self.web_public_url).path.rstrip("/")

    @property
    def secure_cookie(self) -> bool:
        return self.web_public_url.startswith("https://")

    @property
    def mail_ready(self) -> bool:
        return bool(self.smtp_host and self.smtp_from)


@lru_cache
def get_web_settings() -> WebSettings:
    return WebSettings()
