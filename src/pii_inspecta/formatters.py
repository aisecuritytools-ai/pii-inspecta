"""Output formatters for scan results."""

from __future__ import annotations

import json
from typing import Any

from rich.console import Console
from rich.markdown import Markdown
from rich.panel import Panel
from rich.table import Table

from pii_inspecta.models import Finding, ScanResult, Severity


def format_terminal(
    result: ScanResult,
    console: Console | None = None,
    ai_results: dict[str, Any] | None = None,
) -> None:
    """Format scan results for terminal output using Rich."""
    if console is None:
        console = Console()

    if not result.findings:
        console.print("\n[green]No PII leakage findings detected.[/green]\n")
        console.print(f"Files scanned: {result.files_scanned}")
        return

    # Summary
    console.print("\n[bold]PII-Inspecta Scan Results[/bold]\n")

    table = Table(title="Findings Summary")
    table.add_column("Severity", style="bold")
    table.add_column("Count", justify="right")
    table.add_row("[red]Critical[/red]", str(result.critical_count))
    table.add_row("[yellow]High[/yellow]", str(result.high_count))
    table.add_row("[blue]Medium[/blue]", str(result.medium_count))
    table.add_row("[dim]Low[/dim]", str(result.low_count))
    console.print(table)
    console.print()

    # AI filter summary
    if ai_results and "filter" in ai_results:
        f_info = ai_results["filter"]
        console.print(
            Panel(
                f"[green]True Positives:[/green] {f_info['true_positives']}  |  "
                f"[dim]False Positives Removed:[/dim] {f_info['false_positives']}",
                title="AI False Positive Filter",
                border_style="cyan",
            )
        )
        console.print()

    # Detailed findings
    for finding in sorted(result.findings, key=lambda f: f.severity.rank, reverse=True):
        severity_color = _severity_color(finding.severity)
        console.print(
            f"  [{severity_color}]{finding.severity.value.upper()}[/{severity_color}] "
            f"[bold]{finding.rule_id}[/bold] {finding.rule_name}"
        )
        console.print(f"    {finding.location_str}")
        console.print(f"    [dim]{finding.line_content.strip()}[/dim]")
        if finding.suggestion:
            console.print(f"    [italic]Fix: {finding.suggestion}[/italic]")
        console.print()

    # AI Remediation output
    if ai_results and "remediations" in ai_results:
        console.print("\n")
        console.print(Panel("[bold]AI-Powered Remediation[/bold]", border_style="magenta"))
        for entry in ai_results["remediations"]:
            ai_fix = entry.get("ai_remediation", "")
            if ai_fix and not ai_fix.startswith("[AI analysis unavailable"):
                header = f"[bold]{entry.get('rule_id', '?')}[/bold] — {entry.get('file', '?')}:{entry.get('line', '?')}"
                console.print(f"\n  {header}")
                console.print(Panel(Markdown(ai_fix), border_style="dim", padding=(0, 2)))

    # AI Posture Analysis output
    if ai_results and "posture_analysis" in ai_results:
        console.print("\n")
        console.print(
            Panel(
                Markdown(ai_results["posture_analysis"]),
                title="AI Security Posture Analysis",
                border_style="green",
                padding=(1, 2),
            )
        )

    console.print(f"\nFiles scanned: {result.files_scanned}")
    console.print(f"Total findings: {result.total_findings}\n")

    if result.errors:
        console.print(f"[yellow]Errors: {len(result.errors)}[/yellow]")


def format_json(
    result: ScanResult,
    ai_results: dict[str, Any] | None = None,
) -> str:
    """Format scan results as JSON."""
    output: dict[str, Any] = {
        "summary": {
            "files_scanned": result.files_scanned,
            "total_findings": result.total_findings,
            "critical": result.critical_count,
            "high": result.high_count,
            "medium": result.medium_count,
            "low": result.low_count,
        },
        "findings": [_finding_to_dict(f) for f in result.findings],
        "errors": result.errors,
    }

    # Include AI results if available
    if ai_results:
        ai_section: dict[str, Any] = {}
        if "filter" in ai_results:
            ai_section["false_positive_filter"] = {
                "true_positives": ai_results["filter"]["true_positives"],
                "false_positives": ai_results["filter"]["false_positives"],
                "filtered_findings": ai_results["filter"].get("filtered_out", []),
            }
        if "remediations" in ai_results:
            ai_section["remediations"] = [
                {
                    "rule_id": e.get("rule_id"),
                    "file": e.get("file"),
                    "line": e.get("line"),
                    "ai_remediation": e.get("ai_remediation", ""),
                }
                for e in ai_results["remediations"]
            ]
        if "posture_analysis" in ai_results:
            ai_section["posture_analysis"] = ai_results["posture_analysis"]
        output["ai_analysis"] = ai_section

    return json.dumps(output, indent=2, default=str)


def format_sarif(result: ScanResult) -> str:
    """Format scan results as SARIF (Static Analysis Results Interchange Format)."""
    sarif: dict[str, Any] = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "PII-Inspecta",
                        "version": "0.1.0",
                        "informationUri": "https://github.com/aisecuritytools-ai/pii-inspecta",
                        "rules": _build_sarif_rules(result.findings),
                    }
                },
                "results": [_finding_to_sarif_result(f) for f in result.findings],
            }
        ],
    }
    return json.dumps(sarif, indent=2, default=str)


def _severity_color(severity: Severity) -> str:
    """Map severity to Rich color."""
    return {
        Severity.CRITICAL: "red bold",
        Severity.HIGH: "yellow",
        Severity.MEDIUM: "blue",
        Severity.LOW: "dim",
    }[severity]


def _finding_to_dict(finding: Finding) -> dict[str, Any]:
    """Convert a finding to a dictionary."""
    return {
        "file": str(finding.file_path),
        "line": finding.line_number,
        "column": finding.column,
        "rule_id": finding.rule_id,
        "rule_name": finding.rule_name,
        "severity": finding.severity.value,
        "pii_category": finding.pii_category.value,
        "leakage_context": finding.leakage_context.value,
        "message": finding.message,
        "suggestion": finding.suggestion,
        "line_content": finding.line_content,
    }


def _severity_to_sarif(severity: Severity) -> str:
    """Map severity to SARIF level."""
    return {
        Severity.CRITICAL: "error",
        Severity.HIGH: "error",
        Severity.MEDIUM: "warning",
        Severity.LOW: "note",
    }[severity]


def _build_sarif_rules(findings: list[Finding]) -> list[dict[str, Any]]:
    """Build SARIF rule descriptors from findings."""
    seen: dict[str, dict[str, Any]] = {}
    for f in findings:
        if f.rule_id not in seen:
            seen[f.rule_id] = {
                "id": f.rule_id,
                "name": f.rule_name,
                "shortDescription": {"text": f.message},
                "defaultConfiguration": {"level": _severity_to_sarif(f.severity)},
            }
    return list(seen.values())


def _finding_to_sarif_result(finding: Finding) -> dict[str, Any]:
    """Convert a finding to a SARIF result."""
    return {
        "ruleId": finding.rule_id,
        "level": _severity_to_sarif(finding.severity),
        "message": {"text": finding.message},
        "locations": [
            {
                "physicalLocation": {
                    "artifactLocation": {"uri": str(finding.file_path)},
                    "region": {
                        "startLine": finding.line_number,
                        "startColumn": finding.column,
                    },
                }
            }
        ],
    }
