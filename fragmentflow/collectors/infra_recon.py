from __future__ import annotations

import asyncio
import re
import time
from typing import Any, Optional

import httpx

from fragmentflow.collectors.base import BaseCollector
from fragmentflow.config.settings import Settings
from fragmentflow.http.client import RateLimitedClient
from fragmentflow.models.enums import ConfidenceLevel, FragmentType, SourceType
from fragmentflow.models.fragment import AttributeNode, CollectionResult

# Subdomains commonly associated with identity providers — flagged HIGH confidence
_IDP_PATTERNS = re.compile(
    r"(okta|sso|auth|login|saml|adfs|idp|sts|mfa|signon|identity|iam|corp|vpn)",
    re.IGNORECASE,
)


class InfraCollector(BaseCollector):
    """crt.sh subdomain enumeration + SPF/DMARC DNS record extraction.

    No API keys required. crt.sh rate-limits aggressively — client enforces 1 req/2s.

    CLI usage:
        ff collect infra example.com
        ff collect infra example.com --no-subdomains  # DNS only
        ff collect infra example.com --no-dns          # crt.sh only
    """

    name = "infra_recon"

    def __init__(self, settings: Settings) -> None:
        http_client = RateLimitedClient(
            base_url=settings.crtsh_base,
            requests_per_second=0.5,  # 1 request per 2 seconds
            timeout=settings.http_timeout,
        )
        super().__init__(settings, http_client)
        self._dns_resolvers = settings.dns_resolvers

    async def run(
        self,
        target: str,
        include_subdomains: bool = True,
        include_dns: bool = True,
        include_wildcards: bool = False,
        **kwargs: Any,
    ) -> CollectionResult:
        """target: domain string (e.g. 'example.com')."""
        start = time.monotonic()
        attributes: list[AttributeNode] = []
        error: Optional[str] = None

        identity = self._build_identity_node(
            label=target,
            fragment_type=FragmentType.DOMAIN,
            source=SourceType.INFRA_RECON,
            raw={},
            confidence=ConfidenceLevel.HIGH,
        )

        async with self.http:
            try:
                subdomains: list[str] = []
                if include_subdomains:
                    subdomains = await self._query_crtsh(target, include_wildcards)
                    for subdomain in subdomains:
                        confidence = (
                            ConfidenceLevel.HIGH
                            if _IDP_PATTERNS.search(subdomain)
                            else ConfidenceLevel.MEDIUM
                        )
                        attr = self._subdomain_to_attribute(identity.node_id, subdomain, confidence)
                        attributes.append(attr)

                if include_dns:
                    spf = await self._query_spf(target)
                    if spf:
                        attributes.append(
                            self._dns_record_to_attribute(identity.node_id, "SPF", spf)
                        )
                        for include in self._parse_spf_includes(spf):
                            attributes.append(
                                self._build_attribute(
                                    parent_id=identity.node_id,
                                    attribute_type="spf_include",
                                    value=include,
                                    source=SourceType.INFRA_RECON,
                                )
                            )

                    dmarc = await self._query_dmarc(target)
                    if dmarc:
                        attributes.append(
                            self._dns_record_to_attribute(identity.node_id, "DMARC", dmarc)
                        )

                identity.raw.update({
                    "subdomains_found": len(subdomains),
                    "has_spf": any(a.attribute_type == "SPF" for a in attributes),
                    "has_dmarc": any(a.attribute_type == "DMARC" for a in attributes),
                    "idp_subdomains": [
                        a.value for a in attributes
                        if a.attribute_type == "subdomain" and a.metadata.get("idp_pattern")
                    ],
                })

            except Exception as exc:
                self.logger.exception("Unexpected error in infra recon")
                error = f"Unexpected error: {exc}"

        return CollectionResult(
            identity=identity,
            attributes=attributes,
            edges=[],
            collector=self.name,
            duration_seconds=time.monotonic() - start,
            error=error,
        )

    async def _query_crtsh(self, domain: str, include_wildcards: bool) -> list[str]:
        """Query crt.sh for certificate transparency log entries."""
        url = f"/?q=%.{domain}&output=json"
        try:
            response = await self.http.get(url)
            if response.status_code == 404 or not response.text.strip():
                return []
            response.raise_for_status()
            data: list[dict[str, Any]] = response.json()
        except httpx.HTTPError as exc:
            self.logger.warning("crt.sh query failed: %s", exc)
            return []
        except ValueError:
            self.logger.warning("crt.sh returned non-JSON response")
            return []

        seen: set[str] = set()
        subdomains: list[str] = []

        for entry in data:
            name_value = entry.get("name_value", "")
            for name in name_value.splitlines():
                name = name.strip().lower().lstrip("*.")
                if not name or name == domain:
                    continue
                if not include_wildcards and name.startswith("*"):
                    continue
                if name not in seen:
                    seen.add(name)
                    subdomains.append(name)

        return sorted(subdomains)

    async def _query_spf(self, domain: str) -> Optional[str]:
        """Resolve TXT records and extract the SPF record if present."""
        try:
            import dns.resolver
            records = await asyncio.to_thread(
                self._resolve_txt, domain, self._dns_resolvers
            )
            for record in records:
                if record.lower().startswith("v=spf1"):
                    return record
        except Exception as exc:
            self.logger.debug("SPF lookup failed for %s: %s", domain, exc)
        return None

    async def _query_dmarc(self, domain: str) -> Optional[str]:
        """Resolve TXT records from _dmarc.<domain> and extract DMARC record."""
        dmarc_domain = f"_dmarc.{domain}"
        try:
            records = await asyncio.to_thread(
                self._resolve_txt, dmarc_domain, self._dns_resolvers
            )
            for record in records:
                if record.lower().startswith("v=dmarc1"):
                    return record
        except Exception as exc:
            self.logger.debug("DMARC lookup failed for %s: %s", dmarc_domain, exc)
        return None

    @staticmethod
    def _resolve_txt(domain: str, resolvers: list[str]) -> list[str]:
        """Synchronous DNS TXT lookup — intended for asyncio.to_thread."""
        import dns.resolver
        resolver = dns.resolver.Resolver()
        if resolvers:
            resolver.nameservers = resolvers
        try:
            answers = resolver.resolve(domain, "TXT")
            return [b.decode("utf-8") for rdata in answers for b in rdata.strings]
        except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
            return []

    def _parse_spf_includes(self, spf_record: str) -> list[str]:
        """Extract include: and redirect= values from an SPF record."""
        includes = re.findall(r"include:(\S+)", spf_record, re.IGNORECASE)
        redirects = re.findall(r"redirect=(\S+)", spf_record, re.IGNORECASE)
        return includes + redirects

    def _subdomain_to_attribute(
        self, parent_id: str, subdomain: str, confidence: ConfidenceLevel
    ) -> AttributeNode:
        is_idp = bool(_IDP_PATTERNS.search(subdomain))
        return self._build_attribute(
            parent_id=parent_id,
            attribute_type="subdomain",
            value=subdomain,
            source=SourceType.INFRA_RECON,
            confidence=confidence.value,
            idp_pattern=is_idp,
        )

    def _dns_record_to_attribute(
        self, parent_id: str, record_type: str, value: str
    ) -> AttributeNode:
        return self._build_attribute(
            parent_id=parent_id,
            attribute_type=record_type,
            value=value,
            source=SourceType.INFRA_RECON,
            confidence=ConfidenceLevel.HIGH.value,
        )
