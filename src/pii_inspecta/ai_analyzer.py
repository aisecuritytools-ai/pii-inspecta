"""
AI-Powered PII Leakage Analysis Module.

Provides three capabilities:
1. AI Remediation — Context-specific fix recommendations for each finding
2. AI False Positive Filtering — LLM evaluates if a match is real PII or test data
3. AI Posture Analysis — Overall PII leakage summary with prioritized action items

Supports: Ollama (free/local), OpenAI, Amazon Bedrock
"""

from __future__ import annotations

import json
import os
from dataclasses import dataclass, field
from enum import Enum
from typing import Any


class AIProvider(Enum):
    """Supported AI providers."""

    OLLAMA = "ollama"
    OPENAI = "openai"
    BEDROCK = "bedrock"


DEFAULT_MODELS = {
    AIProvider.OLLAMA: "llama3.1",
    AIProvider.OPENAI: "gpt-4o",
    AIProvider.BEDROCK: "us.anthropic.claude-sonnet-4-20250514-v1:0",
}


@dataclass
class AIConfig:
    """AI analysis configuration."""

    provider: AIProvider = AIProvider.OLLAMA
    model_id: str | None = None
    temperature: float = 0.2
    ollama_base_url: str = field(
        default_factory=lambda: os.environ.get("OLLAMA_BASE_URL", "http://localhost:11434")
    )
    openai_api_key: str | None = field(default_factory=lambda: os.environ.get("OPENAI_API_KEY"))
    aws_region: str = field(default_factory=lambda: os.environ.get("AWS_REGION", "us-east-1"))

    def get_model_id(self) -> str:
        return self.model_id or DEFAULT_MODELS[self.provider]


# ─── LLM Client ────────────────────────────────────────────────────────────────


def _call_llm(config: AIConfig, prompt: str) -> str:
    """Send a prompt to the configured LLM and return the response text."""
    if config.provider == AIProvider.OLLAMA:
        return _call_ollama(config, prompt)
    elif config.provider == AIProvider.OPENAI:
        return _call_openai(config, prompt)
    elif config.provider == AIProvider.BEDROCK:
        return _call_bedrock(config, prompt)
    else:
        raise ValueError(f"Unsupported provider: {config.provider}")


def _call_ollama(config: AIConfig, prompt: str) -> str:
    """Call Ollama API (local, free, no API key needed)."""
    import requests

    response = requests.post(
        f"{config.ollama_base_url}/api/generate",
        json={
            "model": config.get_model_id(),
            "prompt": prompt,
            "stream": False,
            "options": {"temperature": config.temperature},
        },
        timeout=120,
    )
    response.raise_for_status()
    result: str = response.json().get("response", "")
    return result


def _call_openai(config: AIConfig, prompt: str) -> str:
    """Call OpenAI API."""
    import requests

    if not config.openai_api_key:
        raise ValueError("OPENAI_API_KEY environment variable required for OpenAI provider")

    response = requests.post(
        "https://api.openai.com/v1/chat/completions",
        headers={
            "Authorization": f"Bearer {config.openai_api_key}",
            "Content-Type": "application/json",
        },
        json={
            "model": config.get_model_id(),
            "messages": [
                {
                    "role": "system",
                    "content": "You are a privacy and security expert specializing in PII data protection.",
                },
                {"role": "user", "content": prompt},
            ],
            "temperature": config.temperature,
            "max_tokens": 2048,
        },
        timeout=120,
    )
    response.raise_for_status()
    result: str = response.json()["choices"][0]["message"]["content"]
    return result


def _call_bedrock(config: AIConfig, prompt: str) -> str:
    """Call Amazon Bedrock Converse API."""
    import boto3  # type: ignore[import-not-found]

    client = boto3.client("bedrock-runtime", region_name=config.aws_region)
    response = client.converse(
        modelId=config.get_model_id(),
        messages=[{"role": "user", "content": [{"text": prompt}]}],
        system=[{"text": "You are a privacy and security expert specializing in PII data protection."}],
        inferenceConfig={"temperature": config.temperature, "maxTokens": 2048},
    )
    result: str = response["output"]["message"]["content"][0]["text"]
    return result


# ─── AI Remediation ────────────────────────────────────────────────────────────

REMEDIATION_PROMPT = """You are a senior privacy engineer. Analyze the following PII data leakage finding and provide a specific, actionable remediation.

**File:** {file_path}
**Line {line_number}:** `{line_content}`
**Rule:** {rule_id} — {rule_name}
**Severity:** {severity}
**PII Category:** {pii_category}
**Leakage Context:** {leakage_context}
**Description:** {message}

Provide your response in this exact format:

**Root Cause:** [One sentence explaining why this is a PII leak]

**Fix:**
1. [Step 1 — specific code change]
2. [Step 2 — if needed]
3. [Step 3 — if needed]

**Code Example (before → after):**
```
// BEFORE (leaking PII):
{line_content}

// AFTER (safe):
[Show the exact fixed code]
```

**Regulatory Impact:** [Which regulations this violates: GDPR, CCPA, HIPAA, PCI-DSS]

Keep it concise and specific to this exact code. No generic advice."""


def generate_remediation(finding_dict: dict[str, Any], config: AIConfig) -> str:
    """Generate AI-powered remediation for a single finding."""
    prompt = REMEDIATION_PROMPT.format(**finding_dict)
    return _call_llm(config, prompt)


# ─── AI False Positive Filter ──────────────────────────────────────────────────

FALSE_POSITIVE_PROMPT = """You are a senior privacy engineer reviewing a static analysis finding. Determine if this is a TRUE PII leakage risk or a FALSE POSITIVE.

**File:** {file_path}
**Line {line_number}:** `{line_content}`
**Rule triggered:** {rule_id} — {rule_name}
**Context (surrounding lines):**
```
{context_lines}
```

Common false positive patterns:
- Test fixtures / mock data / sample data
- Variable declarations without actual PII values
- Comments explaining PII handling
- Schema definitions or type declarations
- Redaction/masking logic (the fix, not the problem)
- Logging of field NAMES without VALUES (e.g., "required fields: email, phone")

Respond with ONLY this JSON (no markdown, no explanation):
{{"verdict": "TRUE_POSITIVE" or "FALSE_POSITIVE", "confidence": 0.0-1.0, "reason": "one sentence"}}"""


def filter_false_positive(
    finding_dict: dict[str, Any],
    context_lines: str,
    config: AIConfig,
) -> dict[str, Any]:
    """
    Use AI to determine if a finding is a true positive or false positive.

    Returns:
        dict with keys: verdict, confidence, reason
    """
    prompt = FALSE_POSITIVE_PROMPT.format(
        context_lines=context_lines,
        **finding_dict,
    )
    response = _call_llm(config, prompt)

    # Parse JSON response
    try:
        # Strip any markdown code block markers
        cleaned = response.strip()
        if cleaned.startswith("```"):
            cleaned = cleaned.split("\n", 1)[1]
        if cleaned.endswith("```"):
            cleaned = cleaned.rsplit("```", 1)[0]
        cleaned = cleaned.strip()
        result = json.loads(cleaned)
        return {
            "verdict": result.get("verdict", "TRUE_POSITIVE"),
            "confidence": float(result.get("confidence", 0.5)),
            "reason": result.get("reason", ""),
        }
    except (json.JSONDecodeError, KeyError, ValueError):
        # If LLM response isn't parseable, treat as true positive (safe default)
        return {
            "verdict": "TRUE_POSITIVE",
            "confidence": 0.5,
            "reason": "AI response could not be parsed; treating as true positive",
        }


def get_context_lines(file_path: str, line_number: int, window: int = 3) -> str:
    """Read surrounding lines from a file for context."""
    from pathlib import Path

    try:
        lines = Path(file_path).read_text(encoding="utf-8", errors="ignore").splitlines()
        start = max(0, line_number - window - 1)
        end = min(len(lines), line_number + window)
        context = []
        for i in range(start, end):
            marker = ">>>" if i == line_number - 1 else "   "
            context.append(f"{marker} {i + 1:4d} | {lines[i]}")
        return "\n".join(context)
    except (OSError, IndexError):
        return "(context unavailable)"


# ─── AI Posture Analysis ───────────────────────────────────────────────────────

POSTURE_PROMPT = """You are a senior privacy consultant. Analyze the following PII leakage scan results and provide an executive assessment.

## Scan Summary

**Target:** {target_path}
**Files scanned:** {files_scanned}
**Total findings:** {total_findings}
- Critical: {critical}
- High: {high}
- Medium: {medium}
- Low: {low}

## Findings by Category:
{findings_by_category}

## Findings Detail:
{findings_detail}

---

Provide your assessment in this exact format:

# PII Leakage Risk Assessment

## Overall Grade: [A/B/C/D/F]

[2-3 sentence executive summary of PII protection posture]

## Critical Issues (Fix Immediately)
[Numbered list of findings requiring immediate action]

## Regulatory Exposure
| Regulation | Exposure | Affected Findings |
|------------|----------|-------------------|
[Table mapping findings to GDPR, CCPA, HIPAA, PCI-DSS violations]

## Prioritized Action Plan
1. [Highest priority with specific action]
2. [Second priority]
3. [Third priority]
4. [Fourth priority]
5. [Fifth priority]

## Quick Wins (< 30 minutes each)
[2-3 specific fixes that can be done immediately]

## Architectural Recommendations
[1-2 systemic improvements: logging frameworks with auto-redaction, DTOs for API responses, etc.]

Keep the assessment specific to the actual findings. No generic privacy advice."""


def generate_posture_analysis(
    target_path: str,
    files_scanned: int,
    findings: list[dict[str, Any]],
    config: AIConfig,
) -> str:
    """Generate AI-powered overall PII leakage posture analysis."""
    total = len(findings)
    critical = sum(1 for f in findings if f.get("severity") == "critical")
    high = sum(1 for f in findings if f.get("severity") == "high")
    medium = sum(1 for f in findings if f.get("severity") == "medium")
    low = sum(1 for f in findings if f.get("severity") == "low")

    # Group by category
    by_category: dict[str, int] = {}
    for f in findings:
        cat = f.get("pii_category", "unknown")
        by_category[cat] = by_category.get(cat, 0) + 1
    findings_by_category = "\n".join(f"- **{cat}**: {count} findings" for cat, count in by_category.items())

    # Findings detail (limit to 20 for prompt size)
    detail_lines = []
    for f in findings[:20]:
        detail_lines.append(
            f"- [{f.get('severity', '?').upper()}] {f.get('rule_id', '?')} "
            f"in `{f.get('file', '?')}:{f.get('line', '?')}` — {f.get('message', '')}"
        )
    if total > 20:
        detail_lines.append(f"... and {total - 20} more findings")
    findings_detail = "\n".join(detail_lines)

    prompt = POSTURE_PROMPT.format(
        target_path=target_path,
        files_scanned=files_scanned,
        total_findings=total,
        critical=critical,
        high=high,
        medium=medium,
        low=low,
        findings_by_category=findings_by_category,
        findings_detail=findings_detail,
    )
    return _call_llm(config, prompt)


# ─── Batch Operations ──────────────────────────────────────────────────────────


def enrich_findings_with_remediation(
    findings: list[dict[str, Any]],
    config: AIConfig,
) -> list[dict[str, Any]]:
    """Add AI remediation to all findings."""
    enriched = []
    for finding in findings:
        try:
            ai_fix = generate_remediation(finding, config)
            finding_copy = dict(finding)
            finding_copy["ai_remediation"] = ai_fix
            enriched.append(finding_copy)
        except Exception as e:
            finding_copy = dict(finding)
            finding_copy["ai_remediation"] = f"[AI analysis unavailable: {e}]"
            enriched.append(finding_copy)
    return enriched


def filter_findings(
    findings: list[dict[str, Any]],
    config: AIConfig,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """
    Filter findings using AI to separate true positives from false positives.

    Returns:
        Tuple of (true_positives, false_positives)
    """
    true_positives = []
    false_positives = []

    for finding in findings:
        try:
            context = get_context_lines(
                str(finding.get("file_path", finding.get("file", ""))),
                int(finding.get("line_number", finding.get("line", 0))),
            )
            result = filter_false_positive(finding, context, config)

            finding_copy = dict(finding)
            finding_copy["ai_filter"] = result

            if result["verdict"] == "FALSE_POSITIVE" and result["confidence"] >= 0.7:
                false_positives.append(finding_copy)
            else:
                true_positives.append(finding_copy)
        except Exception:
            # On error, keep the finding (safe default)
            true_positives.append(finding)

    return true_positives, false_positives
