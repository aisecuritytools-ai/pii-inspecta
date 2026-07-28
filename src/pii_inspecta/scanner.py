"""Core scanning engine for PII-Inspecta."""

from __future__ import annotations

from pathlib import Path
from typing import Dict, Optional, Set

from pii_inspecta.models import ScanConfig, ScanResult
from pii_inspecta.rules import RuleRegistry, get_default_registry

# Language detection by file extension
EXTENSION_MAP: Dict[str, str] = {
    ".java": "java",
    ".kt": "kotlin",
    ".kts": "kotlin",
    ".py": "python",
    ".ts": "typescript",
    ".tsx": "typescript",
    ".js": "javascript",
    ".jsx": "javascript",
    ".go": "go",
    ".rs": "rust",
    ".cs": "csharp",
    ".rb": "ruby",
    ".php": "php",
    ".scala": "scala",
}

# Default directories to skip
DEFAULT_EXCLUDES: Set[str] = {
    "node_modules",
    ".git",
    "__pycache__",
    ".venv",
    "venv",
    "dist",
    "build",
    "target",
    ".gradle",
    ".idea",
    ".vscode",
    "vendor",
    ".mypy_cache",
    ".pytest_cache",
    "coverage",
    ".next",
}


class Scanner:
    """Scans files for PII leakage patterns."""

    def __init__(
        self,
        config: Optional[ScanConfig] = None,
        registry: Optional[RuleRegistry] = None,
    ) -> None:
        self.config = config or ScanConfig()
        self.registry = registry or get_default_registry()

    def scan(self) -> ScanResult:
        """Run a scan against the configured target path."""
        result = ScanResult()
        target = self.config.target_path

        if target.is_file():
            self._scan_file(target, result)
        elif target.is_dir():
            self._scan_directory(target, result)
        else:
            result.errors.append(f"Target path does not exist: {target}")

        return result

    def _scan_directory(self, directory: Path, result: ScanResult) -> None:
        """Recursively scan a directory."""
        for item in sorted(directory.iterdir()):
            if item.name in DEFAULT_EXCLUDES:
                continue
            if any(item.match(pattern) for pattern in self.config.exclude_paths):
                continue

            if item.is_dir():
                self._scan_directory(item, result)
            elif item.is_file():
                self._scan_file(item, result)

    def _scan_file(self, file_path: Path, result: ScanResult) -> None:
        """Scan a single file for PII leakage."""
        language = self._detect_language(file_path)
        if language is None:
            return

        if self.config.include_languages and language not in self.config.include_languages:
            return

        rules = self.registry.get_rules(language)
        if not rules:
            return

        try:
            content = file_path.read_text(encoding="utf-8", errors="ignore")
        except (OSError, PermissionError) as e:
            result.errors.append(f"Cannot read {file_path}: {e}")
            return

        result.files_scanned += 1

        for line_number, line in enumerate(content.splitlines(), start=1):
            # Skip empty lines and very short lines
            if len(line.strip()) < 5:
                continue

            for rule in rules:
                finding = rule.match(line, file_path, line_number)
                if finding and finding.severity >= self.config.severity_threshold:
                    result.findings.append(finding)

    def _detect_language(self, file_path: Path) -> Optional[str]:
        """Detect the programming language from file extension."""
        return EXTENSION_MAP.get(file_path.suffix.lower())
