from __future__ import annotations

import json
from dataclasses import asdict
from datetime import datetime
from typing import Any, Optional

from rich.columns import Columns
from rich.console import Console
from rich.panel import Panel
from rich.progress import Progress, SpinnerColumn, TextColumn
from rich.table import Table
from rich.text import Text

from fragmentflow.models.fragment import AttributeNode, CollectionResult, IdentityNode


def _serialise(obj: Any) -> Any:
    if isinstance(obj, datetime):
        return obj.isoformat()
    if hasattr(obj, "value"):
        return obj.value
    return str(obj)


class ConsoleRenderer:
    """Rich-based terminal output. All CLI commands use this class exclusively."""

    def __init__(self, console: Optional[Console] = None) -> None:
        self.console = console or Console()

    # ------------------------------------------------------------------ #
    #  Generic renderers                                                   #
    # ------------------------------------------------------------------ #

    def render_collection_result(self, result: CollectionResult) -> None:
        """Full output for a completed collection run — dispatches to specialised view."""
        if result.error:
            self.render_error(
                f"[{result.collector.upper()}] Collection failed", result.error
            )

        renderer = {
            "hibp": self.render_hibp_summary,
            "handle_check": self.render_handle_summary,
            "infra_recon": self.render_infra_summary,
            "proxynova": self.render_proxynova_summary,
            "emailrep": self.render_emailrep_summary,
        }.get(result.collector, self._render_generic_summary)

        renderer(result)

    def render_identity_node(self, node: IdentityNode) -> Panel:
        grid = Table.grid(padding=(0, 2))
        grid.add_column(style="bold cyan", no_wrap=True)
        grid.add_column()
        grid.add_row("Target", node.label)
        grid.add_row("Type", node.fragment_type.value)
        grid.add_row("Source", node.source.value)
        grid.add_row("Confidence", node.confidence.value)
        grid.add_row("Collected", node.collected_at.strftime("%Y-%m-%d %H:%M:%S UTC"))
        return Panel(grid, title="[bold]Identity Fragment[/bold]", border_style="blue")

    def render_attributes_table(self, attributes: list[AttributeNode]) -> Table:
        table = Table(show_header=True, header_style="bold magenta", box=None)
        table.add_column("Type", style="cyan", no_wrap=True)
        table.add_column("Value")
        table.add_column("Details", style="dim")
        for attr in attributes:
            details = ", ".join(
                f"{k}={v}" for k, v in attr.metadata.items()
                if v is not None and v != "" and v is not False
            )
            table.add_row(attr.attribute_type, attr.value, details[:80])
        return table

    def render_error(self, message: str, detail: Optional[str] = None) -> None:
        body = Text(message, style="bold red")
        if detail:
            body.append(f"\n{detail}", style="red")
        self.console.print(Panel(body, title="[red]Error[/red]", border_style="red"))

    def render_progress(self, task_description: str) -> Progress:
        return Progress(
            SpinnerColumn(spinner_name="line"),  # ASCII-safe spinner for Windows cp1252
            TextColumn("[progress.description]{task.description}"),
            console=self.console,
        )

    # ------------------------------------------------------------------ #
    #  Collector-specific renderers                                        #
    # ------------------------------------------------------------------ #

    def render_hibp_summary(self, result: CollectionResult) -> None:
        self.console.print(self.render_identity_node(result.identity))

        breaches = [a for a in result.attributes if a.attribute_type == "breach"]
        pastes = [a for a in result.attributes if a.attribute_type == "paste"]

        # Summary panel
        summary = Table.grid(padding=(0, 2))
        summary.add_column(style="bold")
        summary.add_column()
        summary.add_row(
            "Breaches",
            f"[bold {'red' if breaches else 'green'}]{len(breaches)}[/]",
        )
        summary.add_row(
            "Pastes",
            f"[bold {'yellow' if pastes else 'green'}]{len(pastes)}[/]",
        )
        summary.add_row("Duration", f"{result.duration_seconds:.2f}s")
        self.console.print(Panel(summary, title="[bold]HIBP Summary[/bold]", border_style="cyan"))

        if breaches:
            table = Table(show_header=True, header_style="bold red", title="Breaches Found")
            table.add_column("Breach Name")
            table.add_column("Date")
            table.add_column("Data Classes")
            table.add_column("Verified")
            for breach in breaches:
                m = breach.metadata
                data_classes = ", ".join(m.get("data_classes", [])[:5])
                table.add_row(
                    breach.value,
                    m.get("breach_date", ""),
                    data_classes,
                    "[green]Yes[/]" if m.get("is_verified") else "[dim]No[/]",
                )
            self.console.print(table)

        if pastes:
            table = Table(show_header=True, header_style="bold yellow", title="Pastes Found")
            table.add_column("Source/ID")
            table.add_column("Title")
            table.add_column("Email Count")
            for paste in pastes:
                m = paste.metadata
                table.add_row(
                    paste.value,
                    m.get("title", "Untitled"),
                    str(m.get("email_count", "")),
                )
            self.console.print(table)

    def render_handle_summary(self, result: CollectionResult) -> None:
        self.console.print(self.render_identity_node(result.identity))

        hits = [a for a in result.attributes if a.metadata.get("found")]
        misses = [a for a in result.attributes if not a.metadata.get("found")]

        summary = Table.grid(padding=(0, 2))
        summary.add_column(style="bold")
        summary.add_column()
        summary.add_row("Platforms Checked", str(len(result.attributes)))
        summary.add_row("Found", f"[bold green]{len(hits)}[/]")
        summary.add_row("Not Found", f"[dim]{len(misses)}[/]")
        summary.add_row(
            "Hit Rate",
            f"{result.identity.raw.get('hit_rate', 0.0):.1%}",
        )
        summary.add_row("Duration", f"{result.duration_seconds:.2f}s")
        self.console.print(
            Panel(summary, title="[bold]Handle Check Summary[/bold]", border_style="cyan")
        )

        if hits:
            table = Table(show_header=True, header_style="bold green", title="Confirmed Presence")
            table.add_column("Platform")
            table.add_column("URL")
            table.add_column("Confidence")
            for attr in hits:
                m = attr.metadata
                table.add_row(
                    attr.value,
                    m.get("url", ""),
                    m.get("confidence", "medium"),
                )
            self.console.print(table)

    def render_infra_summary(self, result: CollectionResult) -> None:
        self.console.print(self.render_identity_node(result.identity))

        subdomains = [a for a in result.attributes if a.attribute_type == "subdomain"]
        idp_subs = [a for a in subdomains if a.metadata.get("idp_pattern")]
        spf = next((a for a in result.attributes if a.attribute_type == "SPF"), None)
        dmarc = next((a for a in result.attributes if a.attribute_type == "DMARC"), None)

        summary = Table.grid(padding=(0, 2))
        summary.add_column(style="bold")
        summary.add_column()
        summary.add_row("Subdomains", str(len(subdomains)))
        summary.add_row(
            "IDP Subdomains",
            f"[bold {'red' if idp_subs else 'green'}]{len(idp_subs)}[/]",
        )
        summary.add_row("SPF Record", "[green]Found[/]" if spf else "[yellow]Missing[/]")
        summary.add_row("DMARC Record", "[green]Found[/]" if dmarc else "[yellow]Missing[/]")
        summary.add_row("Duration", f"{result.duration_seconds:.2f}s")
        self.console.print(
            Panel(summary, title="[bold]Infra Recon Summary[/bold]", border_style="cyan")
        )

        if idp_subs:
            table = Table(
                show_header=True,
                header_style="bold red",
                title="[red]Identity Provider Subdomains Detected[/red]",
            )
            table.add_column("Subdomain")
            for attr in idp_subs:
                table.add_row(attr.value)
            self.console.print(table)

        if subdomains:
            table = Table(show_header=True, header_style="bold", title="All Subdomains")
            table.add_column("Subdomain")
            table.add_column("IDP?", justify="center")
            for attr in subdomains:
                is_idp = attr.metadata.get("idp_pattern", False)
                table.add_row(
                    f"[red]{attr.value}[/]" if is_idp else attr.value,
                    "[red]YES[/]" if is_idp else "",
                )
            self.console.print(table)

        for record, label in [(spf, "SPF"), (dmarc, "DMARC")]:
            if record:
                self.console.print(
                    Panel(record.value, title=f"[bold]{label} Record[/bold]", border_style="dim")
                )

    def render_proxynova_summary(self, result: CollectionResult) -> None:
        self.console.print(self.render_identity_node(result.identity))

        hits = result.attributes
        total = result.identity.raw.get("total_hits", len(hits))

        summary = Table.grid(padding=(0, 2))
        summary.add_column(style="bold")
        summary.add_column()
        summary.add_row(
            "COMB Hits",
            f"[bold {'red' if total else 'green'}]{total}[/]",
        )
        summary.add_row("Records Returned", str(len(hits)))
        summary.add_row("Duration", f"{result.duration_seconds:.2f}s")
        self.console.print(
            Panel(summary, title="[bold]Proxynova COMB Summary[/bold]", border_style="cyan")
        )

        if hits:
            self.console.print(
                Panel(
                    f"[yellow]{total} leaked credential record(s) found in the COMB dataset.\n"
                    "Credential values are obfuscated. Use this as a signal for further "
                    "investigation — do not attempt to recover plaintext passwords.[/yellow]",
                    title="[bold yellow]Exposure Notice[/bold yellow]",
                    border_style="yellow",
                )
            )

    def render_emailrep_summary(self, result: CollectionResult) -> None:
        self.console.print(self.render_identity_node(result.identity))

        rep_attr = next((a for a in result.attributes if a.attribute_type == "reputation"), None)
        reputation = rep_attr.value if rep_attr else "unknown"
        suspicious = rep_attr.metadata.get("suspicious", False) if rep_attr else False
        references = rep_attr.metadata.get("references", 0) if rep_attr else 0

        rep_color = {"high": "green", "medium": "yellow", "low": "red", "none": "dim"}.get(
            reputation, "white"
        )

        summary = Table.grid(padding=(0, 2))
        summary.add_column(style="bold")
        summary.add_column()
        summary.add_row("Reputation", f"[{rep_color}]{reputation.upper()}[/]")
        summary.add_row("Suspicious", "[red]YES[/]" if suspicious else "[green]No[/]")
        summary.add_row("References", str(references))
        summary.add_row("Duration", f"{result.duration_seconds:.2f}s")
        self.console.print(
            Panel(summary, title="[bold]EmailRep Summary[/bold]", border_style="cyan")
        )

        # Risk flags
        risk_flags = [
            a for a in result.attributes
            if a.attribute_type in (
                "credentials_leaked", "credentials_leaked_recent", "data_breach",
                "malicious_activity", "malicious_activity_recent", "blacklisted",
                "spam", "disposable_address", "spoofable",
            )
        ]
        if risk_flags:
            table = Table(show_header=True, header_style="bold red", title="Risk Signals")
            table.add_column("Signal")
            for flag in risk_flags:
                label = flag.attribute_type.replace("_", " ").title()
                table.add_row(f"[red]{label}[/]")
            self.console.print(table)

        # Domain security posture
        domain_attr = next(
            (a for a in result.attributes if a.attribute_type == "domain_security"), None
        )
        if domain_attr:
            m = domain_attr.metadata
            grid = Table.grid(padding=(0, 2))
            grid.add_column(style="bold")
            grid.add_column()
            grid.add_row("Domain Reputation", domain_attr.value)
            grid.add_row(
                "SPF Strict", "[green]Yes[/]" if m.get("spf_strict") else "[yellow]No[/]"
            )
            grid.add_row(
                "DMARC Enforced", "[green]Yes[/]" if m.get("dmarc_enforced") else "[yellow]No[/]"
            )
            if m.get("days_since_creation"):
                grid.add_row("Domain Age", f"{m['days_since_creation']} days")
            self.console.print(
                Panel(grid, title="[bold]Domain Security Posture[/bold]", border_style="dim")
            )

        # Known social profiles (useful for Week 3 handle correlation)
        profiles = [a for a in result.attributes if a.attribute_type == "social_profile"]
        if profiles:
            self.console.print(
                Panel(
                    "  ".join(f"[cyan]{p.value}[/]" for p in profiles),
                    title="[bold]Known Social Profiles[/bold]",
                    border_style="blue",
                )
            )

    def _render_generic_summary(self, result: CollectionResult) -> None:
        self.console.print(self.render_identity_node(result.identity))
        if result.attributes:
            self.console.print(self.render_attributes_table(result.attributes))

    # ------------------------------------------------------------------ #
    #  JSON serialisation                                                  #
    # ------------------------------------------------------------------ #

    def as_json(self, result: CollectionResult) -> str:
        """JSON serialisation of CollectionResult for --json flag."""
        data = {
            "collector": result.collector,
            "duration_seconds": result.duration_seconds,
            "error": result.error,
            "identity": asdict(result.identity),
            "attributes": [asdict(a) for a in result.attributes],
            "edges": [asdict(e) for e in result.edges],
        }
        return json.dumps(data, default=_serialise, indent=2)
