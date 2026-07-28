"""Detection rules for PII leakage in API responses and error handlers."""

import re

from pii_inspecta.models import LeakageContext, PIICategory, Severity
from pii_inspecta.rules.base import Rule, RuleRegistry


def register_response_rules(registry: RuleRegistry) -> None:
    """Register all response/error-related PII detection rules."""

    # PII in JSON response body
    registry.register(
        Rule(
            id="RESP-001",
            name="Email in API Response",
            description="PII in API response: email address exposed",
            severity=Severity.HIGH,
            pii_category=PIICategory.EMAIL,
            leakage_context=LeakageContext.API_RESPONSE,
            pattern=re.compile(
                r"(response|res|body|json|payload)\s*[.\[]\s*"
                r".*(email|e[-_]?mail[-_]?address)",
                re.IGNORECASE,
            ),
            languages=["java", "kotlin", "python", "typescript", "javascript"],
            suggestion="Use a DTO/serializer that excludes or masks email in the response",
        )
    )

    # SSN/National ID in response
    registry.register(
        Rule(
            id="RESP-002",
            name="SSN in API Response",
            description="Critical: SSN/national ID in API response body",
            severity=Severity.CRITICAL,
            pii_category=PIICategory.SSN,
            leakage_context=LeakageContext.API_RESPONSE,
            pattern=re.compile(
                r"(response|res|body|json|payload)\s*[.\[]\s*"
                r".*(ssn|social[-_]?security|national[-_]?id)",
                re.IGNORECASE,
            ),
            languages=["java", "kotlin", "python", "typescript", "javascript"],
            suggestion="Never expose SSN in API responses; use a separate secure endpoint with audit",
        )
    )

    # Credit card in response
    registry.register(
        Rule(
            id="RESP-003",
            name="Credit Card in API Response",
            description="Critical: credit card data in API response",
            severity=Severity.CRITICAL,
            pii_category=PIICategory.CREDIT_CARD,
            leakage_context=LeakageContext.API_RESPONSE,
            pattern=re.compile(
                r"(response|res|body|json|payload)\s*[.\[]\s*"
                r".*(credit[-_]?card|card[-_]?number|ccn|pan)",
                re.IGNORECASE,
            ),
            languages=["java", "kotlin", "python", "typescript", "javascript"],
            suggestion="Use tokenized card references; never return full card numbers",
        )
    )

    # PII in error messages
    registry.register(
        Rule(
            id="ERR-001",
            name="PII in Exception/Error Message",
            description="PII leakage: sensitive data in error/exception message",
            severity=Severity.HIGH,
            pii_category=PIICategory.GENERIC_PII,
            leakage_context=LeakageContext.ERROR_HANDLER,
            pattern=re.compile(
                r"(throw|raise|Error|Exception)\s*[(\s].*"
                r"(email|password|ssn|credit[-_]?card|phone|passport)",
                re.IGNORECASE,
            ),
            languages=["java", "kotlin", "python", "typescript", "javascript"],
            suggestion="Use generic error messages; log details server-side only",
        )
    )

    # User object directly serialized
    registry.register(
        Rule(
            id="RESP-004",
            name="Full User Object in Response",
            description="Potential PII leakage: entire user object in response",
            severity=Severity.MEDIUM,
            pii_category=PIICategory.GENERIC_PII,
            leakage_context=LeakageContext.API_RESPONSE,
            pattern=re.compile(
                r"(return|respond|send|json)\s*\(?\s*"
                r"(user|customer|patient|member|account)\s*\)?",
                re.IGNORECASE,
            ),
            languages=["java", "kotlin", "python", "typescript", "javascript"],
            suggestion="Use a DTO/view model to control which fields are exposed",
        )
    )

    # Passport number in response
    registry.register(
        Rule(
            id="RESP-005",
            name="Passport Number in Response",
            description="Critical: passport number in API response",
            severity=Severity.CRITICAL,
            pii_category=PIICategory.PASSPORT,
            leakage_context=LeakageContext.API_RESPONSE,
            pattern=re.compile(
                r"(response|res|body|json|payload)\s*[.\[]\s*"
                r".*(passport[-_]?(number|num|no)?)",
                re.IGNORECASE,
            ),
            languages=["java", "kotlin", "python", "typescript", "javascript"],
            suggestion="Never expose passport numbers in responses; mask or omit entirely",
        )
    )

    # PII in string interpolation (template literals, f-strings)
    registry.register(
        Rule(
            id="ERR-002",
            name="PII in String Template/Interpolation",
            description="PII leakage: sensitive data in string template for errors/messages",
            severity=Severity.MEDIUM,
            pii_category=PIICategory.GENERIC_PII,
            leakage_context=LeakageContext.STRING_INTERPOLATION,
            pattern=re.compile(
                r"(f['\"]|`|\$\{).*"
                r"(user\.email|user\.password|user\.ssn|user\.phone"
                r"|customer\.email|customer\.phone|patient\.)",
                re.IGNORECASE,
            ),
            languages=["python", "typescript", "javascript", "kotlin"],
            suggestion="Avoid interpolating PII fields into strings; use IDs or masked values",
        )
    )
