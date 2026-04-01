from __future__ import annotations

import asyncio
import time
from typing import Any, Optional

import httpx

from fragmentflow.collectors.base import BaseCollector
from fragmentflow.config.settings import Settings
from fragmentflow.http.client import RateLimitedClient
from fragmentflow.models.enums import ConfidenceLevel, FragmentType, SourceType
from fragmentflow.models.fragment import AttributeNode, CollectionResult


class HIBPCollector(BaseCollector):
    """HaveIBeenPwned API v3 — breach and paste lookup for an email address.

    Requires HIBP_API_KEY in .env.
    HIBP enforces ~1 request per 1.5 seconds per API key for breachedaccount.

    CLI usage:
        ff collect hibp user@example.com
    """

    name = "hibp"

    _BREACHES_PATH = "/breachedaccount/{email}"
    _PASTES_PATH = "/pasteaccount/{email}"

    def __init__(self, settings: Settings) -> None:
        if not settings.hibp_api_key:
            raise ValueError(
                "HIBP_API_KEY is required for the HIBP collector. "
                "Get a key at https://haveibeenpwned.com/API/Key"
            )
        http_client = RateLimitedClient(
            base_url=settings.hibp_api_base,
            default_headers={
                "hibp-api-key": settings.hibp_api_key,
                "Accept": "application/json",
            },
            requests_per_second=1.0 / settings.hibp_rate_limit_delay,
            timeout=settings.http_timeout,
        )
        super().__init__(settings, http_client)

    async def run(
        self,
        target: str,
        truncate_response: bool = True,
        include_pastes: bool = True,
        **kwargs: Any,
    ) -> CollectionResult:
        """target: email address."""
        start = time.monotonic()
        attributes: list[AttributeNode] = []
        error: Optional[str] = None

        identity = self._build_identity_node(
            label=target,
            fragment_type=FragmentType.EMAIL,
            source=SourceType.HIBP,
            raw={},
            confidence=ConfidenceLevel.HIGH,
        )

        async with self.http:
            try:
                breaches = await self._get_breaches(target, truncate_response)
                for breach in breaches:
                    attributes.append(self._breach_to_attribute(identity.node_id, breach))

                if include_pastes:
                    pastes = await self._get_pastes(target)
                    for paste in pastes:
                        attributes.append(self._paste_to_attribute(identity.node_id, paste))

                identity.raw.update({
                    "breach_count": len(breaches),
                    "paste_count": len([a for a in attributes if a.attribute_type == "paste"]),
                })

            except ValueError as exc:
                error = str(exc)
            except httpx.HTTPError as exc:
                error = f"HTTP error: {exc}"
            except Exception as exc:
                self.logger.exception("Unexpected error in HIBP collector")
                error = f"Unexpected error: {exc}"

        return CollectionResult(
            identity=identity,
            attributes=attributes,
            edges=[],
            collector=self.name,
            duration_seconds=time.monotonic() - start,
            error=error,
        )

    async def _get_breaches(self, email: str, truncate: bool) -> list[dict[str, Any]]:
        """Returns list of breach objects. Empty list = no breaches (HTTP 404)."""
        url = self._BREACHES_PATH.format(email=email)
        params: dict[str, Any] = {}
        if truncate:
            params["truncateResponse"] = "true"

        response = await self.http.get(url, params=params)

        if response.status_code == 404:
            self.logger.info("No breaches found for %s", email)
            return []
        if response.status_code == 400:
            raise ValueError(f"Bad request to HIBP — check email format: {email}")
        if response.status_code == 401:
            raise ValueError("HIBP API key is invalid or expired.")
        if response.status_code == 403:
            raise ValueError("HIBP API key does not have permission for this endpoint.")

        response.raise_for_status()
        return response.json()

    async def _get_pastes(self, email: str) -> list[dict[str, Any]]:
        """Returns list of paste objects. Empty list = no pastes (HTTP 404)."""
        url = self._PASTES_PATH.format(email=email)
        response = await self.http.get(url)

        if response.status_code == 404:
            return []
        if response.status_code in (400, 401, 403):
            self.logger.warning("Paste endpoint returned %d — skipping.", response.status_code)
            return []

        response.raise_for_status()
        return response.json()

    def _breach_to_attribute(self, parent_id: str, breach: dict[str, Any]) -> AttributeNode:
        name = breach.get("Name", "Unknown")
        breach_date = breach.get("BreachDate", "")
        data_classes = breach.get("DataClasses", [])
        is_verified = breach.get("IsVerified", False)
        is_sensitive = breach.get("IsSensitive", False)

        return self._build_attribute(
            parent_id=parent_id,
            attribute_type="breach",
            value=name,
            source=SourceType.HIBP,
            breach_date=breach_date,
            data_classes=data_classes,
            is_verified=is_verified,
            is_sensitive=is_sensitive,
            domain=breach.get("Domain", ""),
            pwn_count=breach.get("PwnCount", 0),
        )

    def _paste_to_attribute(self, parent_id: str, paste: dict[str, Any]) -> AttributeNode:
        source_name = paste.get("Source", "Unknown")
        paste_id = paste.get("Id", "")
        email_count = paste.get("EmailCount", 0)

        return self._build_attribute(
            parent_id=parent_id,
            attribute_type="paste",
            value=f"{source_name}/{paste_id}",
            source=SourceType.HIBP,
            paste_source=source_name,
            paste_id=paste_id,
            email_count=email_count,
            added_date=paste.get("Date", ""),
            title=paste.get("Title", ""),
        )
