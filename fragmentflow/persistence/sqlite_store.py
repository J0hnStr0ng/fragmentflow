"""FragmentStore — SQLite-backed persistence for identity fragments."""
from __future__ import annotations

import json
import sqlite3
import uuid
from datetime import datetime
from typing import Optional

from fragmentflow.models.enums import ConfidenceLevel, FragmentType, SourceType
from fragmentflow.models.fragment import (
    AttributeNode,
    CollectionResult,
    CorrelationEdge,
    IdentityNode,
)

_SCHEMA = """
CREATE TABLE IF NOT EXISTS identity_nodes (
    node_id      TEXT PRIMARY KEY,
    label        TEXT NOT NULL,
    fragment_type TEXT NOT NULL,
    source       TEXT NOT NULL,
    confidence   TEXT NOT NULL,
    collected_at TEXT NOT NULL,
    metadata_json TEXT NOT NULL DEFAULT '{}'
);

CREATE TABLE IF NOT EXISTS attribute_nodes (
    node_id        TEXT PRIMARY KEY,
    parent_id      TEXT NOT NULL REFERENCES identity_nodes(node_id),
    attribute_type TEXT NOT NULL,
    value          TEXT NOT NULL,
    source         TEXT NOT NULL,
    collected_at   TEXT NOT NULL,
    metadata_json  TEXT NOT NULL DEFAULT '{}'
);

CREATE TABLE IF NOT EXISTS correlation_edges (
    edge_id          TEXT PRIMARY KEY,
    source_node_id   TEXT NOT NULL,
    target_node_id   TEXT NOT NULL,
    correlation_type TEXT NOT NULL,
    weight           REAL NOT NULL,
    evidence_json    TEXT NOT NULL DEFAULT '[]',
    created_at       TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS collection_runs (
    run_id           TEXT PRIMARY KEY,
    collector        TEXT NOT NULL,
    target           TEXT NOT NULL,
    started_at       TEXT NOT NULL,
    duration_seconds REAL NOT NULL,
    error            TEXT,
    identity_node_id TEXT REFERENCES identity_nodes(node_id)
);

CREATE INDEX IF NOT EXISTS idx_identity_label  ON identity_nodes(label);
CREATE INDEX IF NOT EXISTS idx_attribute_parent ON attribute_nodes(parent_id);
CREATE INDEX IF NOT EXISTS idx_run_target       ON collection_runs(target);
"""


class FragmentStore:
    """SQLite-backed persistence for identity fragments."""

    def __init__(self, db_path: str = "./fragmentflow.db") -> None:
        self.db_path = db_path
        self._init_db()

    # ------------------------------------------------------------------ #
    #  Internal helpers                                                    #
    # ------------------------------------------------------------------ #

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA foreign_keys=ON")
        return conn

    def _init_db(self) -> None:
        with self._connect() as conn:
            conn.executescript(_SCHEMA)

    # ------------------------------------------------------------------ #
    #  Write operations                                                    #
    # ------------------------------------------------------------------ #

    def save_result(self, result: CollectionResult) -> None:
        """Persist a CollectionResult (identity + attributes + run record) to SQLite."""
        run_id = str(uuid.uuid4())
        node = result.identity

        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO identity_nodes
                    (node_id, label, fragment_type, source, confidence, collected_at, metadata_json)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(node_id) DO UPDATE SET
                    metadata_json = excluded.metadata_json,
                    collected_at  = excluded.collected_at
                """,
                (
                    node.node_id,
                    node.label,
                    node.fragment_type.value,
                    node.source.value,
                    node.confidence.value,
                    node.collected_at.isoformat(),
                    json.dumps(node.metadata),
                ),
            )

            for attr in result.attributes:
                conn.execute(
                    """
                    INSERT OR IGNORE INTO attribute_nodes
                        (node_id, parent_id, attribute_type, value, source,
                         collected_at, metadata_json)
                    VALUES (?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        attr.node_id,
                        attr.parent_id,
                        attr.attribute_type,
                        attr.value,
                        attr.source.value,
                        attr.collected_at.isoformat(),
                        json.dumps(attr.metadata),
                    ),
                )

            conn.execute(
                """
                INSERT INTO collection_runs
                    (run_id, collector, target, started_at,
                     duration_seconds, error, identity_node_id)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    run_id,
                    result.collector,
                    result.identity.label,
                    result.identity.collected_at.isoformat(),
                    result.duration_seconds,
                    result.error,
                    result.identity.node_id,
                ),
            )

    def save_edges(self, edges: list[CorrelationEdge]) -> None:
        """Persist correlation edges."""
        with self._connect() as conn:
            for edge in edges:
                conn.execute(
                    """
                    INSERT OR IGNORE INTO correlation_edges
                        (edge_id, source_node_id, target_node_id, correlation_type,
                         weight, evidence_json, created_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        edge.edge_id,
                        edge.source_node_id,
                        edge.target_node_id,
                        edge.correlation_type,
                        edge.weight,
                        json.dumps(edge.evidence),
                        edge.created_at.isoformat(),
                    ),
                )

    # ------------------------------------------------------------------ #
    #  Read operations                                                     #
    # ------------------------------------------------------------------ #

    def load_all_results(self) -> list[CollectionResult]:
        """Load all stored CollectionResults from the database."""
        with self._connect() as conn:
            runs = conn.execute(
                "SELECT * FROM collection_runs ORDER BY started_at"
            ).fetchall()

            results = []
            for run in runs:
                identity_row = conn.execute(
                    "SELECT * FROM identity_nodes WHERE node_id = ?",
                    (run["identity_node_id"],),
                ).fetchone()
                if not identity_row:
                    continue

                attr_rows = conn.execute(
                    "SELECT * FROM attribute_nodes WHERE parent_id = ?",
                    (identity_row["node_id"],),
                ).fetchall()

                results.append(
                    CollectionResult(
                        identity=_row_to_identity(identity_row),
                        attributes=[_row_to_attribute(r) for r in attr_rows],
                        edges=[],
                        collector=run["collector"],
                        duration_seconds=run["duration_seconds"],
                        error=run["error"],
                    )
                )
        return results

    def load_edges(self) -> list[CorrelationEdge]:
        """Load all stored correlation edges."""
        with self._connect() as conn:
            rows = conn.execute("SELECT * FROM correlation_edges").fetchall()
        return [_row_to_edge(r) for r in rows]

    def query_by_label(self, label: str) -> list[IdentityNode]:
        """Retrieve all IdentityNodes whose label matches exactly."""
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM identity_nodes WHERE label = ?", (label,)
            ).fetchall()
        return [_row_to_identity(r) for r in rows]

    def list_runs(self) -> list[dict]:
        """Return a summary of all collection runs, newest first."""
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT collector, target, started_at, duration_seconds, error
                FROM collection_runs
                ORDER BY started_at DESC
                """
            ).fetchall()
        return [dict(r) for r in rows]


# ------------------------------------------------------------------ #
#  Row mappers                                                         #
# ------------------------------------------------------------------ #

def _row_to_identity(row: sqlite3.Row) -> IdentityNode:
    return IdentityNode(
        node_id=row["node_id"],
        label=row["label"],
        fragment_type=FragmentType(row["fragment_type"]),
        source=SourceType(row["source"]),
        confidence=ConfidenceLevel(row["confidence"]),
        collected_at=datetime.fromisoformat(row["collected_at"]),
        raw={},
        metadata=json.loads(row["metadata_json"]),
    )


def _row_to_attribute(row: sqlite3.Row) -> AttributeNode:
    return AttributeNode(
        node_id=row["node_id"],
        parent_id=row["parent_id"],
        attribute_type=row["attribute_type"],
        value=row["value"],
        source=SourceType(row["source"]),
        collected_at=datetime.fromisoformat(row["collected_at"]),
        metadata=json.loads(row["metadata_json"]),
    )


def _row_to_edge(row: sqlite3.Row) -> CorrelationEdge:
    return CorrelationEdge(
        edge_id=row["edge_id"],
        source_node_id=row["source_node_id"],
        target_node_id=row["target_node_id"],
        correlation_type=row["correlation_type"],
        weight=row["weight"],
        evidence=json.loads(row["evidence_json"]),
        created_at=datetime.fromisoformat(row["created_at"]),
    )
