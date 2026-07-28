"""Output formatters for scan results."""

from __future__ import annotations

import json
from typing import Any, Dict, List, Optional

from rich.console import Console
from rich.table import Table

from pii_inspecta.models import Finding, ScanResult, Severity


def format_terminal(result: ScanResult, console: Optional[Console] = None) -> None:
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

    console.print(f"Files scanned: {result.files_scanned}")
    console.print(f"Total findings: {result.total_findings}\n")

    if result.errors:
        console.print(f"[yellow]Errors: {len(result.errors)}[/yellow]")


def format_json(result: ScanResult) -> str:
    """Format scan results as JSON."""
    output: Dict[str, Any] = {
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
    return json.dumps(output, indent=2, default=str)


def format_sarif(result: ScanResult) -> str:
    """Format scan results as SARIF (Static Analysis Results Interchange Format)."""
    sarif: Dict[str, Any] = {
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


def _finding_to_dict(finding: Finding) -> Dict[str, Any]:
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


def _build_sarif_rules(findings: List[Finding]) -> List[Dict[str, Any]]:
    """Build SARIF rule descriptors from findings."""
    seen: Dict[str, Dict[str, Any]] = {}
    for f in findings:
        if f.rule_id not in seen:
            seen[f.rule_id] = {
                "id": f.rule_id,
                "name": f.rule_name,
                "shortDescription": {"text": f.message},
                "defaultConfiguration": {"level": _severity_to_sarif(f.severity)},
            }
    return list(seen.values())


def _finding_to_sarif_result(finding: Finding) -> Dict[str, Any]:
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
