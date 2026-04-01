from __future__ import annotations

import asyncio
import logging
from dataclasses import dataclass, field
from typing import Any, Optional
from urllib.parse import urlparse

import httpx
from tenacity import (
    retry,
    retry_if_exception_type,
    stop_after_attempt,
    wait_exponential,
)

logger = logging.getLogger(__name__)

# Module-level semaphores keyed by host — shared across all client instances.
# This prevents concurrent collectors from bypassing per-host rate limits.
_host_semaphores: dict[str, asyncio.Semaphore] = {}
_semaphore_lock = asyncio.Lock()


@dataclass
class RetryConfig:
    max_attempts: int = 3
    backoff_multiplier: float = 2.0
    min_wait: float = 1.0
    max_wait: float = 60.0
    retry_on_status: tuple[int, ...] = field(default=(429, 500, 502, 503, 504))


class RateLimitedClient:
    """httpx.AsyncClient wrapper with per-host rate limiting and tenacity backoff.

    Usage:
        async with RateLimitedClient(requests_per_second=1.0) as client:
            response = await client.get("https://api.example.com/endpoint")
    """

    _USER_AGENT = "FragmentFlow/0.1.0 (OSINT research tool; responsible disclosure)"

    def __init__(
        self,
        base_url: str = "",
        default_headers: Optional[dict[str, str]] = None,
        requests_per_second: float = 1.0,
        timeout: int = 15,
        retry_config: Optional[RetryConfig] = None,
    ) -> None:
        self._base_url = base_url
        self._requests_per_second = requests_per_second
        self._min_delay = 1.0 / requests_per_second if requests_per_second > 0 else 0.0
        self._timeout = timeout
        self._retry_config = retry_config or RetryConfig()

        headers = {"User-Agent": self._USER_AGENT}
        if default_headers:
            headers.update(default_headers)

        self._client = httpx.AsyncClient(
            base_url=base_url,
            headers=headers,
            timeout=httpx.Timeout(timeout),
            follow_redirects=True,
        )

    async def _get_semaphore(self, url: str) -> asyncio.Semaphore:
        host = urlparse(url).netloc or urlparse(self._base_url).netloc or "default"
        async with _semaphore_lock:
            if host not in _host_semaphores:
                _host_semaphores[host] = asyncio.Semaphore(1)
        return _host_semaphores[host]

    async def get(self, url: str, **kwargs: Any) -> httpx.Response:
        """Rate-limited GET with automatic retry on transient errors."""
        return await self._request("GET", url, **kwargs)

    async def _request(self, method: str, url: str, **kwargs: Any) -> httpx.Response:
        semaphore = await self._get_semaphore(url)
        async with semaphore:
            response = await self._execute_with_retry(method, url, **kwargs)
            # Polite delay after each request to the same host
            if self._min_delay > 0:
                await asyncio.sleep(self._min_delay)
            return response

    async def _execute_with_retry(
        self, method: str, url: str, **kwargs: Any
    ) -> httpx.Response:
        cfg = self._retry_config
        attempt = 0

        while True:
            attempt += 1
            try:
                response = await self._client.request(method, url, **kwargs)

                if response.status_code == 429:
                    retry_after = float(response.headers.get("Retry-After", cfg.min_wait))
                    logger.warning("Rate-limited by %s. Waiting %.1fs.", url, retry_after)
                    await asyncio.sleep(retry_after)
                    if attempt >= cfg.max_attempts:
                        return response
                    continue

                if response.status_code in cfg.retry_on_status and attempt < cfg.max_attempts:
                    wait = min(cfg.min_wait * (cfg.backoff_multiplier ** (attempt - 1)), cfg.max_wait)
                    logger.warning(
                        "HTTP %d from %s. Retrying in %.1fs (attempt %d/%d).",
                        response.status_code, url, wait, attempt, cfg.max_attempts,
                    )
                    await asyncio.sleep(wait)
                    continue

                return response

            except (httpx.ConnectError, httpx.TimeoutException, httpx.ReadError) as exc:
                if attempt >= cfg.max_attempts:
                    raise
                wait = min(cfg.min_wait * (cfg.backoff_multiplier ** (attempt - 1)), cfg.max_wait)
                logger.warning(
                    "Request error: %s. Retrying in %.1fs (attempt %d/%d).",
                    exc, wait, attempt, cfg.max_attempts,
                )
                await asyncio.sleep(wait)

    async def __aenter__(self) -> "RateLimitedClient":
        await self._client.__aenter__()
        return self

    async def __aexit__(self, *args: Any) -> None:
        await self._client.__aexit__(*args)

    async def aclose(self) -> None:
        await self._client.aclose()
