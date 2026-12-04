"""Runtime settings. Secrets are read from files (mounted from /opt/cybersentinel/secrets), never from env values."""

from functools import lru_cache
from pathlib import Path
from urllib.parse import quote

from pydantic_settings import BaseSettings, SettingsConfigDict


def _read_secret(path: str | None) -> str | None:
    if not path:
        return None
    return Path(path).read_text(encoding="utf-8").strip()


class Settings(BaseSettings):
    # Compose passes unset optional values as empty strings; treat those as "not set".
    model_config = SettingsConfigDict(env_prefix="CS_", extra="ignore", env_ignore_empty=True)

    # Full SQLAlchemy URL (tests, development). When unset, the URL is built from the parts below.
    database_url: str | None = None
    db_host: str = "postgres"
    db_port: int = 5432
    db_name: str = "cybersentinel"
    db_user: str = "cs_app"
    db_password_file: str | None = "/run/secrets/postgres_app"  # noqa: S105 (a path, not a secret)
    db_sslmode: str = "verify-full"
    db_sslrootcert: str = "/run/cs-tls/ca.crt"
    db_pool_size: int = 10

    # 32+ random bytes; encrypts TOTP seeds at rest and keys session token hashing.
    secret_key_file: str | None = "/run/secrets/api_secret_key"  # noqa: S105 (a path)
    secret_key: str | None = None  # tests only

    cookie_secure: bool = True
    session_absolute_hours: int = 8
    session_idle_minutes: int = 30
    pending_login_minutes: int = 5
    login_max_failures: int = 5
    login_lockout_minutes: int = 15
    mfa_issuer: str = "Cyber Sentinel"
    migrate_on_start: bool = False

    # Display: the deployment's time zone and map location (the "monitored site" marker).
    display_timezone: str = "UTC"
    site_label: str | None = None
    site_lat: float | None = None
    site_lon: float | None = None

    # Threat-intelligence feed worker (cs-intel). All traffic goes through the Squid egress proxy.
    egress_proxy: str | None = None
    feed_interval_minutes: int = 60
    feed_nvd_days: int = 7

    def sqlalchemy_url(self) -> str:
        if self.database_url:
            return self.database_url
        pw = quote(_read_secret(self.db_password_file) or "", safe="")
        return (
            f"postgresql+psycopg://{self.db_user}:{pw}@{self.db_host}:{self.db_port}/{self.db_name}"
            f"?sslmode={self.db_sslmode}&sslrootcert={self.db_sslrootcert}"
        )

    def secret_key_bytes(self) -> bytes:
        key = self.secret_key or _read_secret(self.secret_key_file)
        if not key or len(key) < 32:
            raise RuntimeError("API secret key missing or shorter than 32 characters")
        return key.encode()


@lru_cache
def get_settings() -> Settings:
    return Settings()
