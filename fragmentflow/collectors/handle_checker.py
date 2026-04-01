from __future__ import annotations

import asyncio
import json
import re
import time
from dataclasses import dataclass
from enum import Enum
from pathlib import Path
from typing import Any, Optional

import httpx

from fragmentflow.collectors.base import BaseCollector
from fragmentflow.config.settings import Settings
from fragmentflow.http.client import RateLimitedClient
from fragmentflow.models.enums import ConfidenceLevel, FragmentType, SourceType
from fragmentflow.models.fragment import AttributeNode, CollectionResult

_PLATFORMS_FILE = Path(__file__).parent / "data" / "platforms.json"


class ProbeMethod(str, Enum):
    STATUS_CODE = "status_code"
    BODY_REGEX = "body_regex"
    RESPONSE_URL = "response_url"


@dataclass(frozen=True)
class PlatformConfig:
    name: str
    url_template: str
    probe_method: ProbeMethod
    expected_status: int
    error_status: int
    body_match: Optional[str]
    category: str
    requires_auth: bool


@dataclass
class PlatformResult:
    platform: str
    url: str
    found: bool
    confidence: ConfidenceLevel
    status_code: Optional[int] = None
    error: Optional[str] = None


def _load_platforms() -> list[PlatformConfig]:
    data = json.loads(_PLATFORMS_FILE.read_text(encoding="utf-8"))
    return [
        PlatformConfig(
            name=p["name"],
            url_template=p["url_template"],
            probe_method=ProbeMethod(p["probe_method"]),
            expected_status=p["expected_status"],
            error_status=p["error_status"],
            body_match=p.get("body_match"),
            category=p["category"],
            requires_auth=p.get("requires_auth", False),
        )
        for p in data
    ]


PLATFORMS: list[PlatformConfig] = _load_platforms()


class HandleCollector(BaseCollector):
    """Sherlock-style concurrent username probing across 50+ platforms.

    CLI usage:
        ff collect handles johndoe
        ff collect handles johndoe --platforms github,gitlab,reddit
        ff collect handles johndoe --workers 30
    """

    name = "handle_check"

    def __init__(self, settings: Settings) -> None:
        http_client = RateLimitedClient(
            requests_per_second=5.0,  # per-host semaphore enforces actual limits
            timeout=settings.http_timeout,
        )
        super().__init__(settings, http_client)

    async def run(
        self,
        target: str,
        platforms: Optional[list[str]] = None,
        max_workers: int = 20,
        timeout: int = 10,
        **kwargs: Any,
    ) -> CollectionResult:
        """target: username string."""
        start = time.monotonic()
        attributes: list[AttributeNode] = []
        error: Optional[str] = None

        identity = self._build_identity_node(
            label=target,
            fragment_type=FragmentType.USERNAME,
            source=SourceType.HANDLE_CHECK,
            raw={},
            confidence=ConfidenceLevel.MEDIUM,
        )

        platform_list = PLATFORMS
        if platforms:
            names_lower = {p.lower() for p in platforms}
            platform_list = [p for p in PLATFORMS if p.name.lower() in names_lower]

        # Skip platforms requiring auth
        platform_list = [p for p in platform_list if not p.requires_auth]

        async with self.http:
            try:
                semaphore = asyncio.Semaphore(max_workers)
                tasks = [
                    self._probe_with_semaphore(semaphore, target, platform, timeout)
                    for platform in platform_list
                ]
                results: list[PlatformResult] = await asyncio.gather(*tasks)

                for result in results:
                    attributes.append(self._result_to_attribute(identity.node_id, result))

                hits = sum(1 for r in results if r.found)
                identity.raw.update({
                    "platforms_checked": len(results),
                    "platforms_found": hits,
                    "hit_rate": round(hits / len(results), 3) if results else 0.0,
                })

            except Exception as exc:
                self.logger.exception("Unexpected error in handle checker")
                error = f"Unexpected error: {exc}"

        return CollectionResult(
            identity=identity,
            attributes=attributes,
            edges=[],
            collector=self.name,
            duration_seconds=time.monotonic() - start,
            error=error,
        )

    async def _probe_with_semaphore(
        self,
        semaphore: asyncio.Semaphore,
        username: str,
        platform: PlatformConfig,
        timeout: int,
    ) -> PlatformResult:
        async with semaphore:
            return await self._probe_platform(username, platform, timeout)

    async def _probe_platform(
        self, username: str, platform: PlatformConfig, timeout: int
    ) -> PlatformResult:
        url = platform.url_template.format(username=username)

        try:
            response = await self.http.get(url)
            status = response.status_code

            if platform.probe_method == ProbeMethod.STATUS_CODE:
                found = status == platform.expected_status
                confidence = ConfidenceLevel.MEDIUM if found else ConfidenceLevel.LOW

            elif platform.probe_method == ProbeMethod.BODY_REGEX:
                if status == platform.expected_status and platform.body_match:
                    found = bool(re.search(platform.body_match, response.text))
                else:
                    found = False
                confidence = ConfidenceLevel.HIGH if found else ConfidenceLevel.LOW

            elif platform.probe_method == ProbeMethod.RESPONSE_URL:
                final_url = str(response.url)
                found = username.lower() in final_url.lower()
                confidence = ConfidenceLevel.MEDIUM if found else ConfidenceLevel.LOW

            else:
                found = False
                confidence = ConfidenceLevel.LOW

            return PlatformResult(
                platform=platform.name,
                url=url,
                found=found,
                confidence=confidence,
                status_code=status,
            )

        except httpx.TimeoutException:
            return PlatformResult(
                platform=platform.name,
                url=url,
                found=False,
                confidence=ConfidenceLevel.LOW,
                error="timeout",
            )
        except httpx.HTTPError as exc:
            return PlatformResult(
                platform=platform.name,
                url=url,
                found=False,
                confidence=ConfidenceLevel.LOW,
                error=str(exc),
            )

    def _result_to_attribute(self, parent_id: str, result: PlatformResult) -> AttributeNode:
        return self._build_attribute(
            parent_id=parent_id,
            attribute_type="platform_presence",
            value=result.platform,
            source=SourceType.HANDLE_CHECK,
            url=result.url,
            found=result.found,
            confidence=result.confidence.value,
            status_code=result.status_code,
            error=result.error,
        )
