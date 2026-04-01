"""STIXExporter — STIX 2.1 Bundle JSON generator.

STIX object mapping:
    IdentityNode(EMAIL)        → identity  (identity_class: individual)
    IdentityNode(USERNAME)     → user-account
    IdentityNode(DOMAIN)       → domain-name
    AttributeNode(breach)      → observed-data  (with x_* custom properties)
    AttributeNode(credential_exposure) → observed-data
    CorrelationEdge            → relationship

Suitable for import into MISP, OpenCTI, or any STIX 2.1-compatible TIP.
"""
from __future__ import annotations

import json
import uuid
from datetime import datetime, timezone
from typing import Optional

from fragmentflow.models.enums import FragmentType
from fragmentflow.models.fragment import AttributeNode, CollectionResult, CorrelationEdge, IdentityNode

_SPEC = "2.1"


def _now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z")


def _id(obj_type: str) -> str:
    return f"{obj_type}--{uuid.uuid4()}"


class STIXExporter:
    """Generates STIX 2.1 Bundle JSON from CollectionResult objects."""

    def export(
        self,
        results: list[CollectionResult],
        edges: Optional[list[CorrelationEdge]] = None,
        output_path: Optional[str] = None,
    ) -> str:
        """Generate STIX 2.1 Bundle JSON and optionally write to *output_path*.

        Returns the JSON string regardless of whether a file is written.
        """
        objects: list[dict] = []
        node_to_stix: dict[str, str] = {}  # fragmentflow node_id → STIX id

        for result in results:
            stix_obj = self._identity_to_stix(result.identity)
            objects.append(stix_obj)
            node_to_stix[result.identity.node_id] = stix_obj["id"]

            for attr in result.attributes:
                obs = self._attr_to_observed_data(attr, stix_obj["id"])
                if obs:
                    objects.append(obs)

        if edges:
            for edge in edges:
                src = node_to_stix.get(edge.source_node_id)
                tgt = node_to_stix.get(edge.target_node_id)
                if src and tgt:
                    objects.append(self._edge_to_relationship(edge, src, tgt))

        bundle = {
            "type": "bundle",
            "id": _id("bundle"),
            "spec_version": _SPEC,
            "objects": objects,
        }

        output = json.dumps(bundle, indent=2)

        if output_path:
            with open(output_path, "w", encoding="utf-8") as fh:
                fh.write(output)

        return output

    # ------------------------------------------------------------------ #
    #  STIX object builders                                               #
    # ------------------------------------------------------------------ #

    def _identity_to_stix(self, node: IdentityNode) -> dict:
        now = _now()
        confidence = _confidence_int(node.confidence.value)

        if node.fragment_type == FragmentType.EMAIL:
            return {
                "type": "identity",
                "spec_version": _SPEC,
                "id": _id("identity"),
                "created": now,
                "modified": now,
                "name": node.label,
                "identity_class": "individual",
                "confidence": confidence,
                "labels": ["osint", node.source.value],
                "custom_properties": {
                    "x_fragmentflow_node_id": node.node_id,
                    "x_fragmentflow_fragment_type": node.fragment_type.value,
                },
            }

        if node.fragment_type == FragmentType.DOMAIN:
            return {
                "type": "domain-name",
                "spec_version": _SPEC,
                "id": _id("domain-name"),
                "created": now,
                "modified": now,
                "value": node.label,
                "custom_properties": {
                    "x_fragmentflow_node_id": node.node_id,
                    "x_fragmentflow_source": node.source.value,
                },
            }

        # USERNAME, IP_ADDRESS, PGP_KEY, PHONE → user-account
        return {
            "type": "user-account",
            "spec_version": _SPEC,
            "id": _id("user-account"),
            "created": now,
            "modified": now,
            "user_id": node.label,
            "account_type": node.fragment_type.value,
            "confidence": confidence,
            "custom_properties": {
                "x_fragmentflow_node_id": node.node_id,
                "x_fragmentflow_source": node.source.value,
            },
        }

    def _attr_to_observed_data(
        self, attr: AttributeNode, identity_stix_id: str
    ) -> Optional[dict]:
        """Map an AttributeNode to an observed-data SDO, or None if not exportable."""
        now = _now()
        base = {
            "type": "observed-data",
            "spec_version": _SPEC,
            "id": _id("observed-data"),
            "created": now,
            "modified": now,
            "last_observed": now,
            "number_observed": 1,
            "object_refs": [identity_stix_id],
        }

        if attr.attribute_type == "breach":
            return {
                **base,
                "first_observed": attr.metadata.get("breach_date", now),
                "labels": ["breach", attr.value.lower().replace(" ", "-")],
                "custom_properties": {
                    "x_breach_name": attr.value,
                    "x_data_classes": attr.metadata.get("data_classes", []),
                    "x_is_verified": attr.metadata.get("is_verified", False),
                    "x_is_sensitive": attr.metadata.get("is_sensitive", False),
                    "x_fragmentflow_attr_type": "breach",
                    "x_fragmentflow_source": attr.source.value,
                },
            }

        if attr.attribute_type == "credential_exposure":
            return {
                **base,
                "first_observed": now,
                "labels": ["credential-exposure"],
                "custom_properties": {
                    "x_source_dataset": attr.metadata.get("source_dataset", ""),
                    "x_fragmentflow_attr_type": "credential_exposure",
                    "x_fragmentflow_source": attr.source.value,
                },
            }

        if attr.attribute_type == "paste":
            return {
                **base,
                "first_observed": attr.metadata.get("added_date", now),
                "labels": ["paste", attr.metadata.get("paste_source", "unknown")],
                "custom_properties": {
                    "x_paste_source": attr.metadata.get("paste_source", ""),
                    "x_paste_id": attr.metadata.get("paste_id", ""),
                    "x_email_count": attr.metadata.get("email_count", 0),
                    "x_fragmentflow_attr_type": "paste",
                },
            }

        # Attributes that don't map cleanly to STIX observed-data are skipped
        return None

    def _edge_to_relationship(
        self, edge: CorrelationEdge, src_stix: str, tgt_stix: str
    ) -> dict:
        now = _now()
        return {
            "type": "relationship",
            "spec_version": _SPEC,
            "id": _id("relationship"),
            "created": now,
            "modified": now,
            "relationship_type": edge.correlation_type.replace("_", "-"),
            "source_ref": src_stix,
            "target_ref": tgt_stix,
            "confidence": int(edge.weight * 100),
            "description": " | ".join(edge.evidence),
            "custom_properties": {
                "x_fragmentflow_weight": edge.weight,
                "x_fragmentflow_edge_id": edge.edge_id,
                "x_fragmentflow_correlation_type": edge.correlation_type,
            },
        }


# ------------------------------------------------------------------ #
#  Helpers                                                             #
# ------------------------------------------------------------------ #

def _confidence_int(level: str) -> int:
    return {"high": 85, "medium": 50, "low": 20}.get(level, 50)
