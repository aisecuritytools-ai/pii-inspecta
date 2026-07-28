"""CLI interface for PII-Inspecta."""

from __future__ import annotations

from pathlib import Path
from typing import Any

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
@click.option(
    "--ai-remediate",
    is_flag=True,
    default=False,
    help="Enable AI-powered remediation for each finding",
)
@click.option(
    "--ai-analyze",
    is_flag=True,
    default=False,
    help="Enable AI-powered overall posture analysis",
)
@click.option(
    "--ai-filter",
    is_flag=True,
    default=False,
    help="Enable AI-powered false positive filtering",
)
@click.option(
    "--ai-provider",
    type=click.Choice(["ollama", "openai", "bedrock"], case_sensitive=False),
    default="ollama",
    help="AI provider (default: ollama — free, local)",
)
@click.option(
    "--ai-model",
    default=None,
    help="AI model ID (auto-detected if not set)",
)
def scan(
    path: str,
    severity: str,
    output_format: str,
    output_file: str | None,
    exclude: tuple[str, ...],
    language: tuple[str, ...],
    ai_remediate: bool,
    ai_analyze: bool,
    ai_filter: bool,
    ai_provider: str,
    ai_model: str | None,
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

    # AI processing (optional)
    ai_results: dict[str, Any] = {}
    ai_enabled = ai_remediate or ai_analyze or ai_filter

    if ai_enabled and result.findings:
        from pii_inspecta.ai_analyzer import AIConfig, AIProvider

        ai_config = AIConfig(
            provider=AIProvider(ai_provider),
            model_id=ai_model,
        )

        # Convert findings to dicts for AI processing
        from pii_inspecta.formatters import _finding_to_dict

        findings_dicts = [_finding_to_dict(f) for f in result.findings]

        # Add extra fields the AI prompts need
        for fd, finding in zip(findings_dicts, result.findings):
            fd["file_path"] = str(finding.file_path)
            fd["line_number"] = finding.line_number
            fd["line_content"] = finding.line_content

        # AI False Positive Filtering
        if ai_filter:
            from pii_inspecta.ai_analyzer import filter_findings

            console.print("\n[cyan]Running AI false positive filter...[/cyan]")
            true_positives, false_positives = filter_findings(findings_dicts, ai_config)
            ai_results["filter"] = {
                "true_positives": len(true_positives),
                "false_positives": len(false_positives),
                "filtered_out": false_positives,
            }
            findings_dicts = true_positives
            console.print(
                f"  [green]Filtered:[/green] {len(false_positives)} false positives removed, "
                f"{len(true_positives)} true findings remain"
            )

        # AI Remediation
        if ai_remediate:
            from pii_inspecta.ai_analyzer import enrich_findings_with_remediation

            console.print("[cyan]Generating AI remediation...[/cyan]")
            findings_dicts = enrich_findings_with_remediation(findings_dicts, ai_config)
            ai_results["remediations"] = findings_dicts

        # AI Posture Analysis
        if ai_analyze:
            from pii_inspecta.ai_analyzer import generate_posture_analysis

            console.print("[cyan]Generating AI posture analysis...[/cyan]")
            posture = generate_posture_analysis(
                target_path=path,
                files_scanned=result.files_scanned,
                findings=findings_dicts,
                config=ai_config,
            )
            ai_results["posture_analysis"] = posture

    # Format output
    if output_format == "terminal":
        format_terminal(result, console, ai_results=ai_results if ai_enabled else None)
    elif output_format == "json":
        output = format_json(result, ai_results=ai_results if ai_enabled else None)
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

        # Write posture analysis separately if available
        if ai_results.get("posture_analysis") and output_file:
            posture_file = output_file.replace(".sarif", "_posture.md")
            Path(posture_file).write_text(ai_results["posture_analysis"])
            console.print(f"[green]AI posture analysis written to {posture_file}[/green]")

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
