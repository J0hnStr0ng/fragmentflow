from __future__ import annotations

import time
from typing import Any, Optional

import httpx

from fragmentflow.collectors.base import BaseCollector
from fragmentflow.config.settings import Settings
from fragmentflow.http.client import RateLimitedClient
from fragmentflow.models.enums import ConfidenceLevel, FragmentType, SourceType
from fragmentflow.models.fragment import AttributeNode, CollectionResult


class EmailRepCollector(BaseCollector):
    """EmailRep.io — email reputation, breach flags, and social profile mapping.

    Free tier: 1,000 requests/day. API key optional but recommended.
    Get a free key at https://emailrep.io/key

    Does NOT return raw breach names — instead provides risk signals:
    credentials_leaked, malicious_activity, spam, disposable, spoofable, etc.

    CLI usage:
        ff collect emailrep user@example.com
    """

    name = "emailrep"

    _API_BASE = "https://emailrep.io"

    def __init__(self, settings: Settings) -> None:
        headers: dict[str, str] = {"Accept": "application/json"}
        if settings.emailrep_api_key:
            headers["Key"] = settings.emailrep_api_key

        http_client = RateLimitedClient(
            base_url=self._API_BASE,
            default_headers=headers,
            requests_per_second=2.0,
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
            source=SourceType.EMAILREP,
            raw={},
            confidence=ConfidenceLevel.HIGH,
        )

        async with self.http:
            try:
                data = await self._query(target)
                identity.raw.update(data)

                # Top-level reputation signal
                attributes.append(self._build_attribute(
                    parent_id=identity.node_id,
                    attribute_type="reputation",
                    value=data.get("reputation", "unknown"),
                    source=SourceType.EMAILREP,
                    suspicious=data.get("suspicious", False),
                    references=data.get("references", 0),
                ))

                details: dict[str, Any] = data.get("details", {})

                # Breach/credential signals
                for flag, attr_type in [
                    ("credentials_leaked",        "credentials_leaked"),
                    ("credentials_leaked_recent", "credentials_leaked_recent"),
                    ("data_breach",               "data_breach"),
                    ("malicious_activity",        "malicious_activity"),
                    ("malicious_activity_recent", "malicious_activity_recent"),
                    ("blacklisted",               "blacklisted"),
                    ("spam",                      "spam"),
                ]:
                    if details.get(flag):
                        attributes.append(self._build_attribute(
                            parent_id=identity.node_id,
                            attribute_type=flag,
                            value="true",
                            source=SourceType.EMAILREP,
                        ))

                # Email hygiene signals (useful for BEC risk scoring)
                for field, attr_type in [
                    ("disposable",   "disposable_address"),
                    ("free_provider","free_provider"),
                    ("spoofable",    "spoofable"),
                ]:
                    if details.get(field):
                        attributes.append(self._build_attribute(
                            parent_id=identity.node_id,
                            attribute_type=attr_type,
                            value="true",
                            source=SourceType.EMAILREP,
                        ))

                # Domain security posture
                attributes.append(self._build_attribute(
                    parent_id=identity.node_id,
                    attribute_type="domain_security",
                    value=details.get("domain_reputation", "unknown"),
                    source=SourceType.EMAILREP,
                    spf_strict=details.get("spf_strict"),
                    dmarc_enforced=details.get("dmarc_enforced"),
                    new_domain=details.get("new_domain"),
                    days_since_creation=details.get("days_since_domain_creation"),
                ))

                # Known social profiles (useful for handle correlation in Week 3)
                for profile in details.get("profiles", []):
                    attributes.append(self._build_attribute(
                        parent_id=identity.node_id,
                        attribute_type="social_profile",
                        value=profile,
                        source=SourceType.EMAILREP,
                    ))

                # First/last seen dates
                if details.get("first_seen"):
                    attributes.append(self._build_attribute(
                        parent_id=identity.node_id,
                        attribute_type="first_seen",
                        value=details["first_seen"],
                        source=SourceType.EMAILREP,
                    ))
                if details.get("last_seen"):
                    attributes.append(self._build_attribute(
                        parent_id=identity.node_id,
                        attribute_type="last_seen",
                        value=details["last_seen"],
                        source=SourceType.EMAILREP,
                    ))

            except httpx.HTTPStatusError as exc:
                if exc.response.status_code == 400:
                    error = f"Invalid email address format: {target}"
                elif exc.response.status_code == 401:
                    error = "EmailRep API key invalid. Check EMAILREP_API_KEY in .env."
                elif exc.response.status_code == 429:
                    error = "EmailRep daily limit reached (1,000 req/day on free tier)."
                else:
                    error = f"HTTP {exc.response.status_code}: {exc}"
            except httpx.HTTPError as exc:
                error = f"HTTP error: {exc}"
            except Exception as exc:
                self.logger.exception("Unexpected error in EmailRep collector")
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
        response = await self.http.get(f"/{email}")
        response.raise_for_status()
        return response.json()
