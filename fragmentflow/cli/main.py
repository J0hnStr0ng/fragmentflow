from __future__ import annotations

from typing import Annotated, Optional

import typer

from fragmentflow import __version__
from fragmentflow.cli.collect import collect_app
from fragmentflow.cli.export import export_app
from fragmentflow.cli.score import score_app

app = typer.Typer(
    name="ff",
    help=(
        "[bold]FragmentFlow[/bold] — modular OSINT framework for identity intelligence.\n\n"
        "Identify and correlate identity fragments across the public web "
        "to reveal the adversary's view of your organisation's attack surface."
    ),
    rich_markup_mode="rich",
    no_args_is_help=True,
)

app.add_typer(collect_app, name="collect")
app.add_typer(score_app, name="score")
app.add_typer(export_app, name="export")


def _version_callback(value: bool) -> None:
    if value:
        typer.echo(f"FragmentFlow {__version__}")
        raise typer.Exit()


@app.callback()
def main(
    version: Annotated[
        Optional[bool],
        typer.Option(
            "--version",
            "-V",
            callback=_version_callback,
            is_eager=True,
            help="Show version and exit.",
        ),
    ] = None,
) -> None:
    """FragmentFlow identity intelligence framework."""
