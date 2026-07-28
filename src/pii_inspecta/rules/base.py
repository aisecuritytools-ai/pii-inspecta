"""Base rule definitions and registry."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import List, Optional, Pattern

from pii_inspecta.models import (
    Finding,
    LeakageContext,
    PIICategory,
    Severity,
)


@dataclass
class Rule:
    """A detection rule for PII leakage."""

    id: str
    name: str
    description: str
    severity: Severity
    pii_category: PIICategory
    leakage_context: LeakageContext
    pattern: Pattern[str]
    languages: List[str] = field(default_factory=list)
    suggestion: str = ""

    def match(self, line: str, file_path: Path, line_number: int) -> Optional[Finding]:
        """Check if this rule matches a line of code."""
        m = self.pattern.search(line)
        if m:
            return Finding(
                file_path=file_path,
                line_number=line_number,
                column=m.start() + 1,
                line_content=line.rstrip(),
                rule_id=self.id,
                rule_name=self.name,
                severity=self.severity,
                pii_category=self.pii_category,
                leakage_context=self.leakage_context,
                message=self.description,
                suggestion=self.suggestion,
            )
        return None


class RuleRegistry:
    """Registry holding all detection rules."""

    def __init__(self) -> None:
        self._rules: List[Rule] = []

    def register(self, rule: Rule) -> None:
        """Register a rule."""
        self._rules.append(rule)

    def get_rules(self, language: Optional[str] = None) -> List[Rule]:
        """Get all rules, optionally filtered by language."""
        if language is None:
            return list(self._rules)
        return [r for r in self._rules if not r.languages or language in r.languages]

    @property
    def count(self) -> int:
        return len(self._rules)
