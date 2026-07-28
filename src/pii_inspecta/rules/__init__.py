"""Detection rules for PII leakage patterns."""

from pii_inspecta.rules.base import Rule, RuleRegistry
from pii_inspecta.rules.logging_rules import register_logging_rules
from pii_inspecta.rules.response_rules import register_response_rules


def get_default_registry() -> RuleRegistry:
    """Create and return a registry with all default rules loaded."""
    registry = RuleRegistry()
    register_logging_rules(registry)
    register_response_rules(registry)
    return registry


__all__ = ["Rule", "RuleRegistry", "get_default_registry"]
