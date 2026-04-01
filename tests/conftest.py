"""pytest fixtures for FragmentFlow tests."""
from __future__ import annotations

import os
from unittest.mock import AsyncMock, MagicMock

import pytest

from fragmentflow.config.settings import Settings


@pytest.fixture
def settings() -> Settings:
    """Minimal Settings object for unit tests — no .env required."""
    return Settings(
        hibp_api_key="test-api-key",
        hibp_api_base="https://haveibeenpwned.com/api/v3",
        hibp_rate_limit_delay=0.0,  # no delay in tests
        crtsh_base="https://crt.sh",
        dns_resolvers=["8.8.8.8"],
        http_timeout=5,
        http_max_retries=1,
        log_level="DEBUG",
        db_path=":memory:",
        neo4j_uri=None,
        neo4j_user=None,
        neo4j_password=None,
    )
