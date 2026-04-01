from __future__ import annotations

import asyncio
from typing import Annotated, Optional

import typer

from fragmentflow.collectors.emailrep import EmailRepCollector
from fragmentflow.collectors.handle_checker import HandleCollector
from fragmentflow.collectors.hibp import HIBPCollector
from fragmentflow.collectors.infra_recon import InfraCollector
from fragmentflow.collectors.proxynova import ProxynovaCollector
from fragmentflow.config.settings import SettingsError, load_settings
from fragmentflow.output.console import ConsoleRenderer

collect_app = typer.Typer(help="Run OSINT collectors against a target.")
renderer = ConsoleRenderer()


def _settings():
    try:
        return load_settings()
    except SettingsError as exc:
        renderer.render_error("Configuration error", str(exc))
        raise typer.Exit(1)


def _maybe_save(result, save: bool, db: Optional[str], settings) -> None:
    if not save:
        return
    if result.error:
        renderer.console.print(
            f"[dim]Skipping save — collection returned an error: {result.error}[/dim]"
        )
        return
    from fragmentflow.persistence.sqlite_store import FragmentStore

    db_path = db or settings.db_path
    store = FragmentStore(db_path)
    store.save_result(result)
    renderer.console.print(f"[dim]Saved to {db_path}[/dim]")


# ------------------------------------------------------------------ #
#  Breach collectors                                                   #
# ------------------------------------------------------------------ #

@collect_app.command("hibp")
def collect_hibp(
    email: Annotated[str, typer.Argument(help="Target email address")],
    full: Annotated[
        bool,
        typer.Option("--full/--truncate", help="Include full breach details (default: truncated)"),
    ] = False,
    no_pastes: Annotated[
        bool, typer.Option("--no-pastes", help="Skip paste account lookup")
    ] = False,
    output_json: Annotated[
        bool, typer.Option("--json", help="Output raw JSON instead of formatted table")
    ] = False,
    save: Annotated[
        bool, typer.Option("--save", help="Persist result to the local SQLite database")
    ] = False,
    db: Annotated[
        Optional[str],
        typer.Option("--db", help="SQLite database path (default: DB_PATH from .env)"),
    ] = None,
) -> None:
    """Check an email address against HaveIBeenPwned breach and paste databases.

    Requires HIBP_API_KEY in .env — see https://haveibeenpwned.com/API/Key
    """
    settings = _settings()

    try:
        collector = HIBPCollector(settings)
    except ValueError as exc:
        renderer.render_error("HIBP setup failed", str(exc))
        raise typer.Exit(1)

    with renderer.render_progress(f"Querying HIBP for {email}...") as progress:
        progress.add_task("hibp", total=None)
        result = asyncio.run(
            collector.run(email, truncate_response=not full, include_pastes=not no_pastes)
        )

    if output_json:
        typer.echo(renderer.as_json(result))
    else:
        renderer.render_collection_result(result)

    _maybe_save(result, save, db, settings)

    if result.error:
        raise typer.Exit(1)


@collect_app.command("proxynova")
def collect_proxynova(
    email: Annotated[str, typer.Argument(help="Target email address")],
    output_json: Annotated[
        bool, typer.Option("--json", help="Output raw JSON instead of formatted table")
    ] = False,
    save: Annotated[
        bool, typer.Option("--save", help="Persist result to the local SQLite database")
    ] = False,
    db: Annotated[
        Optional[str],
        typer.Option("--db", help="SQLite database path (default: DB_PATH from .env)"),
    ] = None,
) -> None:
    """Check an email against the Proxynova COMB dataset (~3.2B records).

    No API key required. Credential values are obfuscated — only the first 3
    characters of each leaked credential are shown.
    """
    settings = _settings()
    collector = ProxynovaCollector(settings)

    with renderer.render_progress(f"Querying Proxynova COMB for {email}...") as progress:
        progress.add_task("proxynova", total=None)
        result = asyncio.run(collector.run(email))

    if output_json:
        typer.echo(renderer.as_json(result))
    else:
        renderer.render_collection_result(result)

    _maybe_save(result, save, db, settings)

    if result.error:
        raise typer.Exit(1)


@collect_app.command("emailrep")
def collect_emailrep(
    email: Annotated[str, typer.Argument(help="Target email address")],
    output_json: Annotated[
        bool, typer.Option("--json", help="Output raw JSON instead of formatted table")
    ] = False,
    save: Annotated[
        bool, typer.Option("--save", help="Persist result to the local SQLite database")
    ] = False,
    db: Annotated[
        Optional[str],
        typer.Option("--db", help="SQLite database path (default: DB_PATH from .env)"),
    ] = None,
) -> None:
    """Get email reputation, breach flags, and social profiles from EmailRep.io.

    Free tier: 1,000 req/day with a free key (https://emailrep.io/key).
    Works without a key at 10 req/day. Set EMAILREP_API_KEY in .env.
    """
    settings = _settings()
    collector = EmailRepCollector(settings)

    with renderer.render_progress(f"Querying EmailRep for {email}...") as progress:
        progress.add_task("emailrep", total=None)
        result = asyncio.run(collector.run(email))

    if output_json:
        typer.echo(renderer.as_json(result))
    else:
        renderer.render_collection_result(result)

    _maybe_save(result, save, db, settings)

    if result.error:
        raise typer.Exit(1)


@collect_app.command("breach-all")
def collect_breach_all(
    email: Annotated[str, typer.Argument(help="Target email address")],
    output_json: Annotated[
        bool, typer.Option("--json", help="Output raw JSON (one object per source)")
    ] = False,
    save: Annotated[
        bool, typer.Option("--save", help="Persist all results to the local SQLite database")
    ] = False,
    db: Annotated[
        Optional[str],
        typer.Option("--db", help="SQLite database path (default: DB_PATH from .env)"),
    ] = None,
) -> None:
    """Run all available breach collectors against an email address.

    Runs Proxynova + EmailRep (no key required) and HIBP if a key is configured.
    Results are displayed per-source.
    """
    settings = _settings()

    async def run_all():
        collectors = [
            ProxynovaCollector(settings),
            EmailRepCollector(settings),
        ]
        if settings.hibp_api_key:
            collectors.append(HIBPCollector(settings))
        else:
            renderer.console.print(
                "[dim]Skipping HIBP — HIBP_API_KEY not set in .env[/dim]"
            )
        return await asyncio.gather(*[c.run(email) for c in collectors])

    with renderer.render_progress(f"Running all breach collectors for {email}...") as progress:
        progress.add_task("breach-all", total=None)
        results = asyncio.run(run_all())

    for result in results:
        if output_json:
            typer.echo(renderer.as_json(result))
        else:
            renderer.render_collection_result(result)
        _maybe_save(result, save, db, settings)


# ------------------------------------------------------------------ #
#  Other collectors                                                    #
# ------------------------------------------------------------------ #

@collect_app.command("handles")
def collect_handles(
    username: Annotated[str, typer.Argument(help="Username to probe across platforms")],
    platforms: Annotated[
        Optional[str],
        typer.Option("--platforms", "-p", help="Comma-separated platform list (default: all)"),
    ] = None,
    workers: Annotated[
        int, typer.Option("--workers", "-w", help="Max concurrent requests (default: 20)")
    ] = 20,
    timeout: Annotated[
        int, typer.Option("--timeout", "-t", help="Per-request timeout in seconds (default: 10)")
    ] = 10,
    output_json: Annotated[
        bool, typer.Option("--json", help="Output raw JSON instead of formatted table")
    ] = False,
    save: Annotated[
        bool, typer.Option("--save", help="Persist result to the local SQLite database")
    ] = False,
    db: Annotated[
        Optional[str],
        typer.Option("--db", help="SQLite database path (default: DB_PATH from .env)"),
    ] = None,
) -> None:
    """Probe a username across 50+ platforms (Sherlock-style).

    \\b
    Examples:
        ff collect handles johndoe
        ff collect handles johndoe --platforms github,gitlab,reddit
        ff collect handles johndoe --save
    """
    settings = _settings()

    platform_list = [p.strip() for p in platforms.split(",")] if platforms else None
    collector = HandleCollector(settings)

    with renderer.render_progress(f"Probing {username} across platforms...") as progress:
        progress.add_task("handles", total=None)
        result = asyncio.run(
            collector.run(username, platforms=platform_list, max_workers=workers, timeout=timeout)
        )

    if output_json:
        typer.echo(renderer.as_json(result))
    else:
        renderer.render_collection_result(result)

    _maybe_save(result, save, db, settings)

    if result.error:
        raise typer.Exit(1)


@collect_app.command("infra")
def collect_infra(
    domain: Annotated[str, typer.Argument(help="Target domain (e.g. example.com)")],
    no_subdomains: Annotated[
        bool, typer.Option("--no-subdomains", help="Skip crt.sh subdomain enumeration")
    ] = False,
    no_dns: Annotated[
        bool, typer.Option("--no-dns", help="Skip SPF/DMARC DNS record lookup")
    ] = False,
    wildcards: Annotated[
        bool, typer.Option("--wildcards", help="Include wildcard certificate entries")
    ] = False,
    output_json: Annotated[
        bool, typer.Option("--json", help="Output raw JSON instead of formatted table")
    ] = False,
    save: Annotated[
        bool, typer.Option("--save", help="Persist result to the local SQLite database")
    ] = False,
    db: Annotated[
        Optional[str],
        typer.Option("--db", help="SQLite database path (default: DB_PATH from .env)"),
    ] = None,
) -> None:
    """Enumerate subdomains via crt.sh and extract SPF/DMARC DNS records.

    Identity provider subdomains (okta, sso, auth, saml, etc.) are highlighted.
    No API key required.
    """
    settings = _settings()
    collector = InfraCollector(settings)

    with renderer.render_progress(f"Recon on {domain}...") as progress:
        progress.add_task("infra", total=None)
        result = asyncio.run(
            collector.run(
                domain,
                include_subdomains=not no_subdomains,
                include_dns=not no_dns,
                include_wildcards=wildcards,
            )
        )

    if output_json:
        typer.echo(renderer.as_json(result))
    else:
        renderer.render_collection_result(result)

    _maybe_save(result, save, db, settings)

    if result.error:
        raise typer.Exit(1)
