"""CLI interface for PII-Inspecta."""

from __future__ import annotations

from pathlib import Path
from typing import Optional, Tuple

import click
from rich.console import Console

from pii_inspecta import __version__
from pii_inspecta.formatters import format_json, format_sarif, format_terminal
from pii_inspecta.models import ScanConfig, Severity
from pii_inspecta.scanner import Scanner

console = Console()


@click.group()
@click.version_option(version=__version__, prog_name="pii-inspecta")
def main() -> None:
    """PII-Inspecta: Detect PII data leakage in your codebase."""


@main.command()
@click.argument("path", default=".", type=click.Path(exists=True))
@click.option(
    "--severity",
    "-s",
    type=click.Choice(["critical", "high", "medium", "low"], case_sensitive=False),
    default="low",
    help="Minimum severity threshold to report",
)
@click.option(
    "--format",
    "-f",
    "output_format",
    type=click.Choice(["terminal", "json", "sarif"], case_sensitive=False),
    default="terminal",
    help="Output format",
)
@click.option(
    "--output",
    "-o",
    "output_file",
    type=click.Path(),
    default=None,
    help="Write output to file instead of stdout",
)
@click.option(
    "--exclude",
    "-e",
    multiple=True,
    help="Glob patterns for paths to exclude (can be repeated)",
)
@click.option(
    "--language",
    "-l",
    multiple=True,
    help="Only scan files of these languages (can be repeated)",
)
def scan(
    path: str,
    severity: str,
    output_format: str,
    output_file: Optional[str],
    exclude: Tuple[str, ...],
    language: Tuple[str, ...],
) -> None:
    """Scan a directory or file for PII data leakage."""
    config = ScanConfig(
        target_path=Path(path),
        severity_threshold=Severity(severity),
        exclude_paths=list(exclude),
        include_languages=list(language),
        output_format=output_format,
        output_file=output_file,
    )

    scanner = Scanner(config=config)
    result = scanner.scan()

    # Format output
    if output_format == "terminal":
        format_terminal(result, console)
    elif output_format == "json":
        output = format_json(result)
        if output_file:
            Path(output_file).write_text(output)
            console.print(f"[green]Results written to {output_file}[/green]")
        else:
            click.echo(output)
    elif output_format == "sarif":
        output = format_sarif(result)
        if output_file:
            Path(output_file).write_text(output)
            console.print(f"[green]SARIF results written to {output_file}[/green]")
        else:
            click.echo(output)

    # Exit with non-zero if findings above threshold
    if result.critical_count > 0 or result.high_count > 0:
        raise SystemExit(1)


@main.command()
def rules() -> None:
    """List all available detection rules."""
    from pii_inspecta.rules import get_default_registry

    registry = get_default_registry()
    all_rules = registry.get_rules()

    console.print(f"\n[bold]PII-Inspecta Detection Rules ({len(all_rules)} rules)[/bold]\n")

    from rich.table import Table

    table = Table()
    table.add_column("ID", style="bold")
    table.add_column("Name")
    table.add_column("Severity")
    table.add_column("Category")
    table.add_column("Context")

    for rule in sorted(all_rules, key=lambda r: r.id):
        severity_style = {
            Severity.CRITICAL: "red",
            Severity.HIGH: "yellow",
            Severity.MEDIUM: "blue",
            Severity.LOW: "dim",
        }[rule.severity]

        table.add_row(
            rule.id,
            rule.name,
            f"[{severity_style}]{rule.severity.value}[/{severity_style}]",
            rule.pii_category.value,
            rule.leakage_context.value,
        )

    console.print(table)
    console.print()


if __name__ == "__main__":
    main()
