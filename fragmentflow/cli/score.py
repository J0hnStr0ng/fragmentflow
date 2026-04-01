"""score CLI group — correlate and score identity fragments."""
from __future__ import annotations

import json
from dataclasses import asdict
from datetime import datetime
from typing import Annotated, Optional

import typer
from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from fragmentflow.config.settings import SettingsError, load_settings
from fragmentflow.persistence.sqlite_store import FragmentStore
from fragmentflow.scoring.engine import IdentityMatchEngine

score_app = typer.Typer(help="Correlate and score identity fragments.")
console = Console()


def _settings():
    try:
        return load_settings()
    except SettingsError as exc:
        console.print(f"[red]Configuration error:[/red] {exc}")
        raise typer.Exit(1)


@score_app.command("run")
def score_run(
    db: Annotated[
        Optional[str],
        typer.Option("--db", help="SQLite database path (default: DB_PATH from .env)"),
    ] = None,
    output_json: Annotated[
        bool, typer.Option("--json", help="Output correlation edges as JSON")
    ] = False,
) -> None:
    """Cross-correlate all stored fragments using the IdentityMatchEngine.

    Populate the database first with --save on any collect command:

    \\b
        ff collect hibp user@corp.com --save
        ff collect handles johndoe --save
        ff collect emailrep user@corp.com --save
        ff score run
    """
    settings = _settings()
    db_path = db or settings.db_path

    store = FragmentStore(db_path)
    results = store.load_all_results()

    if not results:
        console.print(
            Panel(
                "No stored fragments found.\n\n"
                "Run [cyan]ff collect <command> --save[/cyan] first to populate the database.",
                title="[yellow]No Data[/yellow]",
                border_style="yellow",
            )
        )
        raise typer.Exit(0)

    engine = IdentityMatchEngine()
    edges = engine.score(results)

    if not edges:
        console.print(
            Panel(
                f"Loaded [bold]{len(results)}[/bold] collection result(s) — "
                "no cross-fragment correlations detected.\n\n"
                "Tips:\n"
                "  • Collect from multiple sources for the same target\n"
                "    (e.g. [cyan]hibp[/cyan] + [cyan]emailrep[/cyan] + [cyan]handles[/cyan])\n"
                "  • The email prefix and handle must match for linkage",
                title="[cyan]Score Complete — No Correlations[/cyan]",
                border_style="cyan",
            )
        )
        raise typer.Exit(0)

    store.save_edges(edges)

    if output_json:
        def _default(obj):
            if isinstance(obj, datetime):
                return obj.isoformat()
            return str(obj)

        typer.echo(json.dumps([asdict(e) for e in edges], default=_default, indent=2))
        return

    console.print(
        Panel(
            f"Analysed [bold]{len(results)}[/bold] fragment(s). "
            f"Found [bold green]{len(edges)}[/bold green] correlation edge(s).\n"
            f"[dim]Edges persisted to {db_path}[/dim]",
            title="[bold]Identity Correlation Report[/bold]",
            border_style="green",
        )
    )

    table = Table(show_header=True, header_style="bold magenta", expand=True)
    table.add_column("Correlation Type", style="cyan", no_wrap=True)
    table.add_column("Weight", justify="right", no_wrap=True)
    table.add_column("Evidence", overflow="fold")

    for edge in edges:
        table.add_row(
            edge.correlation_type,
            f"{edge.weight * 100:.0f}%",
            "\n".join(edge.evidence),
        )

    console.print(table)
