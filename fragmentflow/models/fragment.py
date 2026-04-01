from __future__ import annotations

import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Optional

from fragmentflow.models.enums import ConfidenceLevel, FragmentType, SourceType


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _uuid() -> str:
    return str(uuid.uuid4())


@dataclass
class IdentityNode:
    """A unified identity subject — the 'who'."""

    label: str
    fragment_type: FragmentType
    source: SourceType
    raw: dict[str, Any]
    node_id: str = field(default_factory=_uuid)
    confidence: ConfidenceLevel = ConfidenceLevel.MEDIUM
    collected_at: datetime = field(default_factory=_now)
    metadata: dict[str, Any] = field(default_factory=dict)


@dataclass
class AttributeNode:
    """A discrete data point attached to an IdentityNode — the 'what'."""

    parent_id: str
    attribute_type: str
    value: str
    source: SourceType
    node_id: str = field(default_factory=_uuid)
    collected_at: datetime = field(default_factory=_now)
    metadata: dict[str, Any] = field(default_factory=dict)


@dataclass
class CorrelationEdge:
    """A weighted link between two IdentityNodes — the 'connection'."""

    source_node_id: str
    target_node_id: str
    correlation_type: str
    weight: float  # 0.0–1.0
    evidence: list[str] = field(default_factory=list)
    edge_id: str = field(default_factory=_uuid)
    created_at: datetime = field(default_factory=_now)


@dataclass
class CollectionResult:
    """Top-level envelope returned by every collector run."""

    identity: IdentityNode
    attributes: list[AttributeNode]
    edges: list[CorrelationEdge]
    collector: str
    duration_seconds: float
    error: Optional[str] = None

    @property
    def succeeded(self) -> bool:
        return self.error is None

    def summary(self) -> dict[str, Any]:
        return {
            "collector": self.collector,
            "target": self.identity.label,
            "fragment_type": self.identity.fragment_type.value,
            "attributes_found": len(self.attributes),
            "edges": len(self.edges),
            "duration_seconds": round(self.duration_seconds, 2),
            "error": self.error,
        }
