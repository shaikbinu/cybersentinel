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
    # Known-bad indicator feeds (abuse.ch Feodo Tracker, Spamhaus DROP). Off until their hosts are on the approved
    # Squid allowlist (deploy/config/squid/intel-feeds.txt).
    feed_indicators: bool = False
    # Indicator lookups never send names in these domains (comma-separated, e.g. "tsh.ae,corp.example") to a service.
    internal_domains: str = ""
    # Address of the console (https://<CS_FQDN>), for the "Open in Cyber Sentinel" link in notifications.
    console_url: str = ""
    # MISP (module 4, step 32): REST API on the internal network; the worker pulls IDS-flagged indicators.
    misp_url: str = ""
    misp_key_file: str = ""
    # AI (module 5). The API reaches models only through the AI Gateway; the SOC works with AI off.
    ai_enabled: bool = False
    ai_gateway_url: str = ""
    ai_gateway_token_file: str = ""
    ai_models: str = ""            # comma-separated allowlist for the gateway; empty = every installed model
    ai_timeout_seconds: int = 300  # CPU inference can be slow
    ollama_url: str = "http://172.31.40.1:11434"
    ai_embed_model: str = ""        # module 6: embedding model for the knowledge search (e.g. qwen3-embedding:0.6b)
    ai_auto_summary: bool = True     # cs-ai-worker summarises new and growing open incidents
    ai_auto_digest: bool = True      # when idle: daily SOC briefing, report summaries, noise-tuning proposals
    # Claude review (review.py): the model the AI Gateway asks, through the egress proxy only (CS_EGRESS_PROXY)
    claude_model: str = "claude-opus-5-5"

    # Wazuh connector (cs-wazuh, module 2). Credentials come from OpenBao (kv/connectors/wazuh) via AppRole.
    bao_addr: str = "https://openbao:8200"
    bao_cacert: str = "/run/cs-tls/ca.crt"
    bao_role_id_file: str | None = None
    bao_secret_id_file: str | None = None
    wazuh_indexer_url: str = "https://172.16.30.170:9200"
    wazuh_api_url: str = "https://172.16.30.170:55000"
    # Daily indices; {date} is replaced by YYYY.MM.DD for each day in the search window.
    wazuh_alert_index: str = "wazuh-alerts-4.x-{date}"
    # Wazuh rule level 7+ are the alerts worth an analyst's attention; the full stream stays in Wazuh.
    wazuh_min_level: int = 7
    # Incidents (module 3): alerts at or above this level open an incident on their own; anything below only
    # through a correlation rule. Suppressed alerts never open or join an incident.
    incident_min_level: int = 12
    incident_lookback_hours: int = 2
    # Alerts in these Wazuh rule groups, or tagged with a MITRE ATT&CK technique, are never suppressed: they always
    # reach the SOC stream, whatever the suppression list says.
    noise_protected_groups: str = (
        "authentication_failed,authentication_failures,invalid_login,brute_force,attack,attacks,exploit_attempt,"
        "malware,virus,virustotal,yara,rootcheck,syscheck,syscheck_file,syscheck_registry,ids,suricata,"
        "web_attack,sql_injection,recon,scan,privilege_escalation,account_changed,adduser,policy_changed,"
        "audit_command,win_group_changed,vulnerability-detector"
    )
    wazuh_poll_seconds: int = 30
    wazuh_agents_minutes: int = 5
    wazuh_backfill_hours: int = 1
    alert_retention_days: int = 90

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
