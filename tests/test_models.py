"""Tests for core data models."""
from fragmentflow.models.enums import ConfidenceLevel, FragmentType, SourceType
from fragmentflow.models.fragment import (
    AttributeNode,
    CollectionResult,
    CorrelationEdge,
    IdentityNode,
)


def test_identity_node_defaults():
    node = IdentityNode(
        label="user@example.com",
        fragment_type=FragmentType.EMAIL,
        source=SourceType.HIBP,
        raw={},
    )
    assert node.node_id  # UUID assigned
    assert node.confidence == ConfidenceLevel.MEDIUM
    assert node.collected_at is not None


def test_collection_result_succeeded():
    identity = IdentityNode(
        label="x",
        fragment_type=FragmentType.USERNAME,
        source=SourceType.HANDLE_CHECK,
        raw={},
    )
    result = CollectionResult(
        identity=identity,
        attributes=[],
        edges=[],
        collector="handle_check",
        duration_seconds=1.0,
    )
    assert result.succeeded is True
    assert result.error is None


def test_collection_result_failed():
    identity = IdentityNode(
        label="x",
        fragment_type=FragmentType.USERNAME,
        source=SourceType.HANDLE_CHECK,
        raw={},
    )
    result = CollectionResult(
        identity=identity,
        attributes=[],
        edges=[],
        collector="handle_check",
        duration_seconds=0.5,
        error="API key missing",
    )
    assert result.succeeded is False
    assert "API key" in result.error


def test_collection_result_summary():
    identity = IdentityNode(
        label="example.com",
        fragment_type=FragmentType.DOMAIN,
        source=SourceType.INFRA_RECON,
        raw={},
    )
    attr = AttributeNode(
        parent_id=identity.node_id,
        attribute_type="subdomain",
        value="sso.example.com",
        source=SourceType.INFRA_RECON,
    )
    result = CollectionResult(
        identity=identity,
        attributes=[attr],
        edges=[],
        collector="infra_recon",
        duration_seconds=2.1,
    )
    summary = result.summary()
    assert summary["attributes_found"] == 1
    assert summary["collector"] == "infra_recon"
