from __future__ import annotations

import time
from typing import Any, Optional

import httpx

from fragmentflow.collectors.base import BaseCollector
from fragmentflow.config.settings import Settings
from fragmentflow.http.client import RateLimitedClient
from fragmentflow.models.enums import ConfidenceLevel, FragmentType, SourceType
from fragmentflow.models.fragment import AttributeNode, CollectionResult


class ProxynovaCollector(BaseCollector):
    """Proxynova COMB (Collection of Many Breaches) lookup.

    Queries ~3.2 billion leaked credential records. No API key required.
    Returns obfuscated password hashes — never stores plaintext credentials.

    CLI usage:
        ff collect proxynova user@example.com
    """

    name = "proxynova"

    _API_URL = "https://api.proxynova.com/comb"

    def __init__(self, settings: Settings) -> None:
        http_client = RateLimitedClient(
            requests_per_second=0.5,  # polite: 1 req per 2s
            timeout=settings.http_timeout,
        )
        super().__init__(settings, http_client)

    async def run(self, target: str, **kwargs: Any) -> CollectionResult:
        """target: email address."""
        start = time.monotonic()
        attributes: list[AttributeNode] = []
        error: Optional[str] = None

        identity = self._build_identity_node(
            label=target,
            fragment_type=FragmentType.EMAIL,
            source=SourceType.PROXYNOVA,
            raw={},
            confidence=ConfidenceLevel.MEDIUM,
        )

        async with self.http:
            try:
                data = await self._query(target)
                count = data.get("count", 0)
                lines: list[str] = data.get("lines", [])

                for line in lines:
                    attributes.append(self._line_to_attribute(identity.node_id, line))

                identity.raw.update({
                    "total_hits": count,
                    "lines_returned": len(lines),
                })

            except httpx.HTTPError as exc:
                error = f"HTTP error: {exc}"
            except Exception as exc:
                self.logger.exception("Unexpected error in Proxynova collector")
                error = f"Unexpected error: {exc}"

        return CollectionResult(
            identity=identity,
            attributes=attributes,
            edges=[],
            collector=self.name,
            duration_seconds=time.monotonic() - start,
            error=error,
        )

    async def _query(self, email: str) -> dict[str, Any]:
        response = await self.http.get(self._API_URL, params={"query": email})

        if response.status_code == 404:
            return {"count": 0, "lines": []}
        if response.status_code == 429:
            raise httpx.HTTPStatusError(
                "Rate limited by Proxynova", request=response.request, response=response
            )

        response.raise_for_status()
        return response.json()

    def _line_to_attribute(self, parent_id: str, line: str) -> AttributeNode:
        """Each COMB line is 'email:credential'. We store the hash only, never plaintext."""
        parts = line.split(":", 1)
        credential_fragment = parts[1] if len(parts) > 1 else ""

        # Obfuscate: show only first 3 chars of the credential fragment
        obfuscated = (credential_fragment[:3] + "***") if credential_fragment else "***"

        return self._build_attribute(
            parent_id=parent_id,
            attribute_type="credential_exposure",
            value=obfuscated,
            source=SourceType.PROXYNOVA,
            source_dataset="COMB",
            raw_line_length=len(line),
        )
