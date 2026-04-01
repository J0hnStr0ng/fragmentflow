"""Tests for the infrastructure recon collector."""
from __future__ import annotations

from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from fragmentflow.collectors.infra_recon import InfraCollector


@pytest.fixture
def infra(settings):
    return InfraCollector(settings)


@pytest.mark.asyncio
async def test_crtsh_deduplication(infra):
    """crt.sh entries with duplicate subdomains should be deduplicated."""
    crtsh_data = [
        {"name_value": "sub.example.com\n*.example.com"},
        {"name_value": "sub.example.com"},  # duplicate
        {"name_value": "mail.example.com"},
    ]

    mock_response = MagicMock()
    mock_response.status_code = 200
    mock_response.text = "data"
    mock_response.json.return_value = crtsh_data

    with patch.object(infra.http, "get", new=AsyncMock(return_value=mock_response)):
        subdomains = await infra._query_crtsh("example.com", include_wildcards=False)

    assert subdomains.count("sub.example.com") == 1
    assert "mail.example.com" in subdomains
    # Wildcard filtered out
    assert not any("*" in s for s in subdomains)


@pytest.mark.asyncio
async def test_idp_subdomain_flagged(infra):
    """Subdomains matching IDP patterns should get HIGH confidence."""
    crtsh_data = [
        {"name_value": "sso.example.com"},
        {"name_value": "mail.example.com"},
    ]

    mock_response = MagicMock()
    mock_response.status_code = 200
    mock_response.text = "data"
    mock_response.json.return_value = crtsh_data

    dns_mock = AsyncMock(return_value=None)

    with patch.object(infra.http, "get", new=AsyncMock(return_value=mock_response)):
        with patch.object(infra.http, "__aenter__", new=AsyncMock(return_value=infra.http)):
            with patch.object(infra.http, "__aexit__", new=AsyncMock(return_value=None)):
                with patch.object(infra, "_query_spf", new=dns_mock):
                    with patch.object(infra, "_query_dmarc", new=dns_mock):
                        result = await infra.run("example.com", include_dns=False)

    sso_attr = next((a for a in result.attributes if a.value == "sso.example.com"), None)
    assert sso_attr is not None
    assert sso_attr.metadata["idp_pattern"] is True


def test_parse_spf_includes(infra):
    spf = "v=spf1 include:_spf.google.com include:mail.zendesk.com redirect=_spf.example.com ~all"
    includes = infra._parse_spf_includes(spf)
    assert "_spf.google.com" in includes
    assert "mail.zendesk.com" in includes
    assert "_spf.example.com" in includes
