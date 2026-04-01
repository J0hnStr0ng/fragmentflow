from __future__ import annotations

import logging
import uuid
from abc import ABC, abstractmethod
from typing import Any

from fragmentflow.config.settings import Settings
from fragmentflow.http.client import RateLimitedClient
from fragmentflow.models.enums import ConfidenceLevel, FragmentType, SourceType
from fragmentflow.models.fragment import AttributeNode, CollectionResult, IdentityNode


class BaseCollector(ABC):
    """Abstract base for all FragmentFlow collectors.

    All collectors must implement `name` and `run()`. The helper methods
    `_build_identity_node` and `_build_attribute` ensure consistent node
    construction across implementations.

    Implementations must not raise exceptions from `run()` — errors should
    be captured in `CollectionResult.error` so the CLI can display them
    gracefully without aborting a multi-collector pipeline.
    """

    def __init__(self, settings: Settings, http_client: RateLimitedClient) -> None:
        self.settings = settings
        self.http = http_client
        self.logger = logging.getLogger(self.__class__.__name__)

    @property
    @abstractmethod
    def name(self) -> str:
        """Unique short identifier for this collector (e.g. 'hibp')."""
        ...

    @abstractmethod
    async def run(self, target: str, **kwargs: Any) -> CollectionResult:
        """Execute collection against *target*.

        Never raises — all exceptions must be caught and surfaced via
        CollectionResult.error.
        """
        ...

    def _build_identity_node(
        self,
        label: str,
        fragment_type: FragmentType,
        source: SourceType,
        raw: dict[str, Any],
        confidence: ConfidenceLevel = ConfidenceLevel.MEDIUM,
        **metadata: Any,
    ) -> IdentityNode:
        return IdentityNode(
            label=label,
            fragment_type=fragment_type,
            source=source,
            raw=raw,
            confidence=confidence,
            metadata=dict(metadata),
        )

    def _build_attribute(
        self,
        parent_id: str,
        attribute_type: str,
        value: str,
        source: SourceType,
        **metadata: Any,
    ) -> AttributeNode:
        return AttributeNode(
            parent_id=parent_id,
            attribute_type=attribute_type,
            value=value,
            source=source,
            metadata=dict(metadata),
        )
