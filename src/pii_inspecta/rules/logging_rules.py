"""Detection rules for PII leakage in logging statements."""

import re

from pii_inspecta.models import LeakageContext, PIICategory, Severity
from pii_inspecta.rules.base import Rule, RuleRegistry


def register_logging_rules(registry: RuleRegistry) -> None:
    """Register all logging-related PII detection rules."""

    # Email in logs
    registry.register(
        Rule(
            id="LOG-001",
            name="Email in Log Statement",
            description="PII leakage: email address logged directly",
            severity=Severity.HIGH,
            pii_category=PIICategory.EMAIL,
            leakage_context=LeakageContext.LOGGING,
            pattern=re.compile(
                r"(log(ger)?|LOG)\."
                r"(info|debug|warn|error|trace|fatal)"
                r"\s*\(.*"
                r"(email|e[-_]?mail|mail[-_]?address)",
                re.IGNORECASE,
            ),
            languages=["java", "kotlin", "python", "typescript", "javascript"],
            suggestion="Use a masked/redacted representation instead of raw email",
        )
    )

    # Password in logs
    registry.register(
        Rule(
            id="LOG-002",
            name="Password in Log Statement",
            description="Critical PII leakage: password logged directly",
            severity=Severity.CRITICAL,
            pii_category=PIICategory.PASSWORD,
            leakage_context=LeakageContext.LOGGING,
            pattern=re.compile(
                r"(log(ger)?|LOG)\."
                r"(info|debug|warn|error|trace|fatal)"
                r"\s*\(.*"
                r"(password|passwd|pwd|secret|credential)",
                re.IGNORECASE,
            ),
            languages=["java", "kotlin", "python", "typescript", "javascript"],
            suggestion="Never log passwords or credentials, even in debug mode",
        )
    )

    # Phone number in logs
    registry.register(
        Rule(
            id="LOG-003",
            name="Phone Number in Log Statement",
            description="PII leakage: phone number logged directly",
            severity=Severity.HIGH,
            pii_category=PIICategory.PHONE,
            leakage_context=LeakageContext.LOGGING,
            pattern=re.compile(
                r"(log(ger)?|LOG)\."
                r"(info|debug|warn|error|trace|fatal)"
                r"\s*\(.*"
                r"(phone|mobile|cell|telephone)[-_]?(number|num|no)?",
                re.IGNORECASE,
            ),
            languages=["java", "kotlin", "python", "typescript", "javascript"],
            suggestion="Log only masked phone numbers (e.g., ***-***-1234)",
        )
    )

    # SSN in logs
    registry.register(
        Rule(
            id="LOG-004",
            name="SSN in Log Statement",
            description="Critical PII leakage: SSN/national ID logged",
            severity=Severity.CRITICAL,
            pii_category=PIICategory.SSN,
            leakage_context=LeakageContext.LOGGING,
            pattern=re.compile(
                r"(log(ger)?|LOG)\."
                r"(info|debug|warn|error|trace|fatal)"
                r"\s*\(.*"
                r"(ssn|social[-_]?security|national[-_]?id|nino)",
                re.IGNORECASE,
            ),
            languages=["java", "kotlin", "python", "typescript", "javascript"],
            suggestion="Never log SSN or national ID numbers",
        )
    )

    # Credit card in logs
    registry.register(
        Rule(
            id="LOG-005",
            name="Credit Card in Log Statement",
            description="Critical PII leakage: credit card number logged",
            severity=Severity.CRITICAL,
            pii_category=PIICategory.CREDIT_CARD,
            leakage_context=LeakageContext.LOGGING,
            pattern=re.compile(
                r"(log(ger)?|LOG)\."
                r"(info|debug|warn|error|trace|fatal)"
                r"\s*\(.*"
                r"(credit[-_]?card|card[-_]?number|ccn|pan|card[-_]?num)",
                re.IGNORECASE,
            ),
            languages=["java", "kotlin", "python", "typescript", "javascript"],
            suggestion="Never log credit card numbers; use tokenized references",
        )
    )

    # Date of birth in logs
    registry.register(
        Rule(
            id="LOG-006",
            name="Date of Birth in Log Statement",
            description="PII leakage: date of birth logged",
            severity=Severity.MEDIUM,
            pii_category=PIICategory.DATE_OF_BIRTH,
            leakage_context=LeakageContext.LOGGING,
            pattern=re.compile(
                r"(log(ger)?|LOG)\."
                r"(info|debug|warn|error|trace|fatal)"
                r"\s*\(.*"
                r"(date[-_]?of[-_]?birth|dob|birth[-_]?date)",
                re.IGNORECASE,
            ),
            languages=["java", "kotlin", "python", "typescript", "javascript"],
            suggestion="Avoid logging date of birth; use age range if needed",
        )
    )

    # Address in logs
    registry.register(
        Rule(
            id="LOG-007",
            name="Address in Log Statement",
            description="PII leakage: physical address logged",
            severity=Severity.MEDIUM,
            pii_category=PIICategory.ADDRESS,
            leakage_context=LeakageContext.LOGGING,
            pattern=re.compile(
                r"(log(ger)?|LOG)\."
                r"(info|debug|warn|error|trace|fatal)"
                r"\s*\(.*"
                r"(home[-_]?address|street[-_]?address|postal[-_]?address"
                r"|mailing[-_]?address|residential[-_]?address)",
                re.IGNORECASE,
            ),
            languages=["java", "kotlin", "python", "typescript", "javascript"],
            suggestion="Log only city/country if location context is needed",
        )
    )

    # Print statements with PII (Python-specific)
    registry.register(
        Rule(
            id="LOG-008",
            name="PII in Print Statement",
            description="PII leakage: sensitive data in print statement",
            severity=Severity.HIGH,
            pii_category=PIICategory.GENERIC_PII,
            leakage_context=LeakageContext.PRINT_STATEMENT,
            pattern=re.compile(
                r"print\s*\(.*"
                r"(email|password|ssn|credit[-_]?card|phone|passport)",
                re.IGNORECASE,
            ),
            languages=["python"],
            suggestion="Remove print statements containing PII; use structured logging with redaction",
        )
    )

    # Console.log with PII (JavaScript/TypeScript)
    registry.register(
        Rule(
            id="LOG-009",
            name="PII in Console Output",
            description="PII leakage: sensitive data in console output",
            severity=Severity.HIGH,
            pii_category=PIICategory.GENERIC_PII,
            leakage_context=LeakageContext.PRINT_STATEMENT,
            pattern=re.compile(
                r"console\.(log|warn|error|info|debug)\s*\(.*"
                r"(email|password|ssn|credit[-_]?card|phone|passport)",
                re.IGNORECASE,
            ),
            languages=["typescript", "javascript"],
            suggestion="Remove console statements with PII; use a logging library with redaction",
        )
    )

    # Health data in logs
    registry.register(
        Rule(
            id="LOG-010",
            name="Health Data in Log Statement",
            description="PII leakage: health/medical data logged",
            severity=Severity.CRITICAL,
            pii_category=PIICategory.HEALTH_DATA,
            leakage_context=LeakageContext.LOGGING,
            pattern=re.compile(
                r"(log(ger)?|LOG)\."
                r"(info|debug|warn|error|trace|fatal)"
                r"\s*\(.*"
                r"(diagnosis|medical[-_]?record|patient[-_]?id"
                r"|health[-_]?data|prescription)",
                re.IGNORECASE,
            ),
            languages=["java", "kotlin", "python", "typescript", "javascript"],
            suggestion="Health data is HIPAA-regulated; never log patient information",
        )
    )
