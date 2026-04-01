"""CypherExporter — Neo4j Cypher MERGE script generator.

Output graph schema:
    (:IdentityFragment {node_id, label, fragment_type, source, confidence, collected_at})
    (:Attribute        {node_id, attribute_type, value, source, collected_at})
    (:IdentityFragment)-[:HAS_ATTRIBUTE]->(:Attribute)
    (:IdentityFragment)-[:CORRELATES_TO {edge_id, correlation_type, weight}]->(:IdentityFragment)
"""
from __future__ import annotations

from typing import Optional

from fragmentflow.models.fragment import CollectionResult, CorrelationEdge


class CypherExporter:
    """Generates Neo4j Cypher MERGE statements from CollectionResult objects."""

    _HEADER = """\
// FragmentFlow — Neo4j Cypher import script
// Run with: cypher-shell -u neo4j -p <password> -f output.cypher
// Or paste into Neo4j Browser.
"""

    def export(
        self,
        results: list[CollectionResult],
        edges: Optional[list[CorrelationEdge]] = None,
        output_path: Optional[str] = None,
    ) -> str:
        """Generate Cypher script and optionally write to *output_path*.

        Returns the Cypher string regardless of whether a file is written.
        """
        lines: list[str] = [self._HEADER]

        # ---- Identity fragment nodes ---------------------------------- #
        lines.append("// ── Identity Fragment nodes ─────────────────────────────────")
        for result in results:
            node = result.identity
            props = _props(
                node_id=node.node_id,
                label=node.label,
                fragment_type=node.fragment_type.value,
                source=node.source.value,
                confidence=node.confidence.value,
                collected_at=node.collected_at.isoformat(),
            )
            lines.append(
                f"MERGE (i:IdentityFragment {{node_id: {_s(node.node_id)}}})\n"
                f"  SET i += {props};"
            )
        lines.append("")

        # ---- Attribute nodes ------------------------------------------ #
        lines.append("// ── Attribute nodes ──────────────────────────────────────────")
        for result in results:
            for attr in result.attributes:
                attr_props = _props(
                    node_id=attr.node_id,
                    attribute_type=attr.attribute_type,
                    value=attr.value,
                    source=attr.source.value,
                    collected_at=attr.collected_at.isoformat(),
                )
                lines.append(
                    f"MERGE (a:Attribute {{node_id: {_s(attr.node_id)}}})\n"
                    f"  SET a += {attr_props};"
                )
                lines.append(
                    f"MATCH (i:IdentityFragment {{node_id: {_s(attr.parent_id)}}}),\n"
                    f"      (a:Attribute        {{node_id: {_s(attr.node_id)}}})\n"
                    f"  MERGE (i)-[:HAS_ATTRIBUTE]->(a);"
                )
        lines.append("")

        # ---- Correlation edges ---------------------------------------- #
        if edges:
            lines.append("// ── Correlation edges ────────────────────────────────────────")
            for edge in edges:
                lines.append(
                    f"MATCH (s:IdentityFragment {{node_id: {_s(edge.source_node_id)}}}),\n"
                    f"      (t:IdentityFragment {{node_id: {_s(edge.target_node_id)}}})\n"
                    f"  MERGE (s)-[r:CORRELATES_TO {{edge_id: {_s(edge.edge_id)}}}]->(t)\n"
                    f"  SET r.correlation_type = {_s(edge.correlation_type)},\n"
                    f"      r.weight            = {edge.weight:.4f};"
                )
            lines.append("")

        cypher = "\n".join(lines)

        if output_path:
            with open(output_path, "w", encoding="utf-8") as fh:
                fh.write(cypher)

        return cypher


# ------------------------------------------------------------------ #
#  Cypher serialisation helpers                                        #
# ------------------------------------------------------------------ #

def _s(value: str) -> str:
    """Escape and single-quote a string for Cypher."""
    escaped = value.replace("\\", "\\\\").replace("'", "\\'")
    return f"'{escaped}'"


def _props(**kwargs: str) -> str:
    """Build a Cypher property map literal from keyword arguments."""
    parts = [f"{k}: {_s(v)}" for k, v in kwargs.items()]
    return "{" + ", ".join(parts) + "}"
