"""Tests for the HIBP collector."""
from __future__ import annotations

from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from fragmentflow.collectors.hibp import HIBPCollector
from fragmentflow.config.settings import Settings


@pytest.fixture
def hibp(settings) -> HIBPCollector:
    return HIBPCollector(settings)


@pytest.mark.asyncio
async def test_hibp_no_breaches(hibp):
    """HTTP 404 from HIBP should return empty attributes, no error."""
    mock_response = MagicMock()
    mock_response.status_code = 404

    with patch.object(hibp.http, "get", new=AsyncMock(return_value=mock_response)):
        with patch.object(hibp.http, "__aenter__", new=AsyncMock(return_value=hibp.http)):
            with patch.object(hibp.http, "__aexit__", new=AsyncMock(return_value=None)):
                result = await hibp.run("nobody@example.com", include_pastes=False)

    assert result.succeeded
    assert result.attributes == []
    assert result.identity.label == "nobody@example.com"


@pytest.mark.asyncio
async def test_hibp_breaches_found(hibp):
    """Breach list from HIBP should produce one attribute per breach."""
    breach_data = [
        {"Name": "Adobe", "BreachDate": "2013-10-04", "DataClasses": ["Email addresses"], "IsVerified": True, "IsSensitive": False, "Domain": "adobe.com", "PwnCount": 152445165},
        {"Name": "LinkedIn", "BreachDate": "2012-05-05", "DataClasses": ["Email addresses", "Passwords"], "IsVerified": True, "IsSensitive": False, "Domain": "linkedin.com", "PwnCount": 164611595},
    ]

    mock_breach_response = MagicMock()
    mock_breach_response.status_code = 200
    mock_breach_response.json.return_value = breach_data

    mock_paste_response = MagicMock()
    mock_paste_response.status_code = 404

    call_count = 0

    async def mock_get(url, **kwargs):
        nonlocal call_count
        call_count += 1
        if "breachedaccount" in url:
            return mock_breach_response
        return mock_paste_response

    with patch.object(hibp.http, "get", new=mock_get):
        with patch.object(hibp.http, "__aenter__", new=AsyncMock(return_value=hibp.http)):
            with patch.object(hibp.http, "__aexit__", new=AsyncMock(return_value=None)):
                result = await hibp.run("victim@example.com")

    assert result.succeeded
    breach_attrs = [a for a in result.attributes if a.attribute_type == "breach"]
    assert len(breach_attrs) == 2
    assert breach_attrs[0].value == "Adobe"
    assert breach_attrs[1].value == "LinkedIn"


def test_hibp_missing_api_key():
    """Missing API key should raise ValueError on instantiation."""
    settings = Settings(
        hibp_api_key="",
        hibp_api_base="https://haveibeenpwned.com/api/v3",
        hibp_rate_limit_delay=0.0,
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
    with pytest.raises(ValueError, match="HIBP_API_KEY"):
        HIBPCollector(settings)
