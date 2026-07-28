"""Data models for PII-Inspecta findings and configuration."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import Dict, List, Optional


class Severity(Enum):
    """Severity levels for PII findings."""

    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"

    @property
    def rank(self) -> int:
        """Numeric rank for comparison (higher = more severe)."""
        ranks = {
            Severity.CRITICAL: 4,
            Severity.HIGH: 3,
            Severity.MEDIUM: 2,
            Severity.LOW: 1,
        }
        return ranks[self]

    def __ge__(self, other: "Severity") -> bool:
        return self.rank >= other.rank

    def __gt__(self, other: "Severity") -> bool:
        return self.rank > other.rank

    def __le__(self, other: "Severity") -> bool:
        return self.rank <= other.rank

    def __lt__(self, other: "Severity") -> bool:
        return self.rank < other.rank


class PIICategory(Enum):
    """Categories of PII data."""

    EMAIL = "email"
    PHONE = "phone"
    SSN = "ssn"
    CREDIT_CARD = "credit_card"
    PASSWORD = "password"
    ADDRESS = "address"
    NAME = "name"
    DATE_OF_BIRTH = "date_of_birth"
    PASSPORT = "passport"
    HEALTH_DATA = "health_data"
    FINANCIAL = "financial"
    IP_ADDRESS = "ip_address"
    GENERIC_PII = "generic_pii"


class LeakageContext(Enum):
    """Context where PII leakage occurs."""

    LOGGING = "logging"
    API_RESPONSE = "api_response"
    ERROR_HANDLER = "error_handler"
    DEBUG_OUTPUT = "debug_output"
    PRINT_STATEMENT = "print_statement"
    COMMENT = "comment"
    STRING_INTERPOLATION = "string_interpolation"


@dataclass
class Finding:
    """A single PII leakage finding."""

    file_path: Path
    line_number: int
    column: int
    line_content: str
    rule_id: str
    rule_name: str
    severity: Severity
    pii_category: PIICategory
    leakage_context: LeakageContext
    message: str
    suggestion: str = ""

    @property
    def location_str(self) -> str:
        """Human-readable location string."""
        return f"{self.file_path}:{self.line_number}:{self.column}"


@dataclass
class ScanResult:
    """Aggregated results of a scan."""

    findings: List[Finding] = field(default_factory=list)
    files_scanned: int = 0
    errors: List[str] = field(default_factory=list)

    @property
    def total_findings(self) -> int:
        return len(self.findings)

    @property
    def critical_count(self) -> int:
        return sum(1 for f in self.findings if f.severity == Severity.CRITICAL)

    @property
    def high_count(self) -> int:
        return sum(1 for f in self.findings if f.severity == Severity.HIGH)

    @property
    def medium_count(self) -> int:
        return sum(1 for f in self.findings if f.severity == Severity.MEDIUM)

    @property
    def low_count(self) -> int:
        return sum(1 for f in self.findings if f.severity == Severity.LOW)

    def filter_by_severity(self, min_severity: Severity) -> List[Finding]:
        """Return findings at or above the given severity."""
        return [f for f in self.findings if f.severity >= min_severity]


@dataclass
class ScanConfig:
    """Configuration for a scan run."""

    target_path: Path = field(default_factory=lambda: Path("."))
    severity_threshold: Severity = Severity.LOW
    exclude_paths: List[str] = field(default_factory=list)
    include_languages: List[str] = field(default_factory=list)
    custom_patterns: List[Dict[str, str]] = field(default_factory=list)
    output_format: str = "terminal"
    output_file: Optional[str] = None
