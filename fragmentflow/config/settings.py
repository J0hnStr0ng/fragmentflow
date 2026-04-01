from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional

from dotenv import load_dotenv


class SettingsError(Exception):
    """Raised when a required environment variable is missing."""


def _env(key: str, default: Optional[str] = None, required: bool = False) -> str:
    value = os.environ.get(key, default)
    if required and not value:
        raise SettingsError(
            f"Missing required environment variable: {key}\n"
            f"Copy .env.example to .env and fill in your credentials."
        )
    return value or ""


@dataclass(frozen=True)
class Settings:
    hibp_api_key: str
    hibp_api_base: str
    hibp_rate_limit_delay: float
    emailrep_api_key: str          # optional — free tier works without it
    crtsh_base: str
    dns_resolvers: list[str]
    http_timeout: int
    http_max_retries: int
    log_level: str
    db_path: str
    neo4j_uri: Optional[str]
    neo4j_user: Optional[str]
    neo4j_password: Optional[str]


def load_settings(env_file: Optional[str] = None) -> Settings:
    """Load .env then construct Settings from environment variables."""
    env_path = env_file or Path.cwd() / ".env"
    load_dotenv(env_path, override=False)

    hibp_api_key = _env("HIBP_API_KEY", required=False)
    if not hibp_api_key:
        import warnings
        warnings.warn(
            "HIBP_API_KEY not set — HIBP collector will fail. "
            "Get a key at https://haveibeenpwned.com/API/Key",
            stacklevel=2,
        )

    resolvers_raw = _env("DNS_RESOLVERS", "8.8.8.8,1.1.1.1")
    dns_resolvers = [r.strip() for r in resolvers_raw.split(",") if r.strip()]

    return Settings(
        hibp_api_key=hibp_api_key,
        hibp_api_base=_env("HIBP_API_BASE", "https://haveibeenpwned.com/api/v3"),
        hibp_rate_limit_delay=float(_env("HIBP_RATE_LIMIT_DELAY", "1.5")),
        emailrep_api_key=_env("EMAILREP_API_KEY", ""),
        crtsh_base=_env("CRTSH_BASE", "https://crt.sh"),
        dns_resolvers=dns_resolvers,
        http_timeout=int(_env("HTTP_TIMEOUT", "15")),
        http_max_retries=int(_env("HTTP_MAX_RETRIES", "3")),
        log_level=_env("LOG_LEVEL", "INFO"),
        db_path=_env("DB_PATH", "./fragmentflow.db"),
        neo4j_uri=_env("NEO4J_URI") or None,
        neo4j_user=_env("NEO4J_USER") or None,
        neo4j_password=_env("NEO4J_PASSWORD") or None,
    )
