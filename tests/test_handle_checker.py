"""Tests for the handle checker collector."""
from __future__ import annotations

from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from fragmentflow.collectors.handle_checker import (
    HandleCollector,
    PLATFORMS,
    PlatformConfig,
    ProbeMethod,
)
from fragmentflow.models.enums import ConfidenceLevel


@pytest.fixture
def handle_collector(settings):
    return HandleCollector(settings)


def test_platforms_loaded():
    """Platform registry must be non-empty and well-formed."""
    assert len(PLATFORMS) >= 50
    for p in PLATFORMS:
        assert p.name
        assert "{username}" in p.url_template
        assert isinstance(p.probe_method, ProbeMethod)


@pytest.mark.asyncio
async def test_handle_found_on_github(handle_collector, settings):
    """Status-code probe: 200 → found=True."""
    github = next(p for p in PLATFORMS if p.name == "GitHub")

    mock_response = MagicMock()
    mock_response.status_code = 200
    mock_response.url = MagicMock()
    mock_response.url.__str__ = lambda s: "https://github.com/johndoe"

    with patch.object(handle_collector.http, "get", new=AsyncMock(return_value=mock_response)):
        result = await handle_collector._probe_platform("johndoe", github, timeout=5)

    assert result.found is True
    assert result.confidence == ConfidenceLevel.MEDIUM


@pytest.mark.asyncio
async def test_handle_not_found(handle_collector):
    """Status-code probe: 404 → found=False."""
    github = next(p for p in PLATFORMS if p.name == "GitHub")

    mock_response = MagicMock()
    mock_response.status_code = 404
    mock_response.url = MagicMock()
    mock_response.url.__str__ = lambda s: "https://github.com/404"

    with patch.object(handle_collector.http, "get", new=AsyncMock(return_value=mock_response)):
        result = await handle_collector._probe_platform("xyznotexist99999", github, timeout=5)

    assert result.found is False


@pytest.mark.asyncio
async def test_run_filters_platforms(handle_collector):
    """--platforms filter should restrict probing to named platforms only."""
    mock_response = MagicMock()
    mock_response.status_code = 200
    mock_response.text = ""
    mock_response.url = MagicMock()
    mock_response.url.__str__ = lambda s: ""

    get_calls: list[str] = []

    async def mock_get(url, **kwargs):
        get_calls.append(url)
        return mock_response

    with patch.object(handle_collector.http, "get", new=mock_get):
        with patch.object(handle_collector.http, "__aenter__", new=AsyncMock(return_value=handle_collector.http)):
            with patch.object(handle_collector.http, "__aexit__", new=AsyncMock(return_value=None)):
                result = await handle_collector.run(
                    "johndoe",
                    platforms=["GitHub", "GitLab"],
                )

    assert len(get_calls) == 2
    assert any("github.com" in u for u in get_calls)
    assert any("gitlab.com" in u for u in get_calls)
