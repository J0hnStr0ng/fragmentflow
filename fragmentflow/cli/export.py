"""export CLI group — export fragments to Neo4j Cypher or STIX 2.1."""
from __future__ import annotations

import json
from typing import Annotated, Optional

import typer
from rich.console import Console
from rich.panel import Panel

from fragmentflow.config.settings import SettingsError, load_settings
from fragmentflow.exporters.neo4j_exporter import CypherExporter
from fragmentflow.exporters.stix_exporter import STIXExporter
from fragmentflow.persistence.sqlite_store import FragmentStore

export_app = typer.Typer(help="Export stored fragments to Neo4j Cypher or STIX 2.1.")
console = Console()


def _settings():
    try:
        return load_settings()
    except SettingsError as exc:
        console.print(f"[red]Configuration error:[/red] {exc}")
        raise typer.Exit(1)


def _load(db: Optional[str]) -> tuple[FragmentStore, str]:
    settings = _settings()
    db_path = db or settings.db_path
    return FragmentStore(db_path), db_path


def _require_results(store: FragmentStore) -> list:
    results = store.load_all_results()
    if not results:
        console.print(
            Panel(
                "No stored fragments found.\n"
                "Run [cyan]ff collect <command> --save[/cyan] first.",
                title="[yellow]No Data[/yellow]",
                border_style="yellow",
            )
        )
        raise typer.Exit(0)
    return results


@export_app.command("neo4j")
def export_neo4j(
    output: Annotated[
        Optional[str],
        typer.Option("--output", "-o", help="Output .cypher file (default: stdout)"),
    ] = None,
    db: Annotated[
        Optional[str],
        typer.Option("--db", help="SQLite database path (default: DB_PATH from .env)"),
    ] = None,
) -> None:
    """Generate a Neo4j Cypher MERGE script from all stored fragments and edges.

    \\b
    Examples:
        ff export neo4j --output graph.cypher
        ff export neo4j | cypher-shell -u neo4j -p secret
    """
    store, _db_path = _load(db)
    results = _require_results(store)
    edges = store.load_edges()

    cypher = CypherExporter().export(results, edges=edges or None, output_path=output)

    if output:
        attr_count = sum(len(r.attributes) for r in results)
        console.print(f"[green]Cypher script written to[/green] {output}")
        console.print(f"  Identity nodes : {len(results)}")
        console.print(f"  Attribute nodes: {attr_count}")
        if edges:
            console.print(f"  Correlation edges: {len(edges)}")
    else:
        typer.echo(cypher)


@export_app.command("stix")
def export_stix(
    output: Annotated[
        Optional[str],
        typer.Option("--output", "-o", help="Output .json file (default: stdout)"),
    ] = None,
    db: Annotated[
        Optional[str],
        typer.Option("--db", help="SQLite database path (default: DB_PATH from .env)"),
    ] = None,
) -> None:
    """Export stored fragments as a STIX 2.1 Bundle JSON.

    Suitable for import into MISP, OpenCTI, or any STIX-compatible TIP.

    \\b
    Examples:
        ff export stix --output bundle.json
        ff export stix | python -m json.tool   # pretty-print to stdout
    """
    store, _db_path = _load(db)
    results = _require_results(store)
    edges = store.load_edges()

    bundle_json = STIXExporter().export(results, edges=edges or None, output_path=output)

    if output:
        obj_count = len(json.loads(bundle_json)["objects"])
        console.print(f"[green]STIX 2.1 Bundle written to[/green] {output}")
        console.print(f"  STIX objects: {obj_count}")
    else:
        typer.echo(bundle_json)
