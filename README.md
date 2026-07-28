# PII-Inspecta

> Detect PII data leakage in your codebase before it reaches production.

PII-Inspecta is an open-source static analysis tool that scans your source code for patterns that leak Personally Identifiable Information (PII) through logs, API responses, error messages, and debug output.

## Why?

PII leakage is one of the most common privacy violations in software. Developers inadvertently log sensitive data, expose it in error responses, or include it in debug output. PII-Inspecta catches these issues early in the development lifecycle.

## Features

- Pattern-based detection of PII leakage across multiple languages
- Supports Java, Kotlin, Python, TypeScript, and JavaScript
- Detects PII in logging statements, API responses, error handlers, and debug output
- AI-powered remediation with context-specific fix recommendations
- AI-powered false positive filtering to reduce noise
- AI-powered posture analysis with executive risk summary
- Multi-provider AI: Ollama (free/local), OpenAI, Amazon Bedrock
- Configurable severity levels and custom rules
- Multiple output formats: terminal, JSON, SARIF
- CI/CD integration via GitHub Actions
- Low false-positive rate through context-aware analysis

## Quick Start

```bash
# Install from PyPI
pip install pii-inspecta

# Scan a directory
pii-inspecta scan ./src

# Scan with specific severity threshold
pii-inspecta scan ./src --severity high

# Output as SARIF for GitHub Code Scanning
pii-inspecta scan ./src --format sarif --output results.sarif

# With AI remediation (requires Ollama running locally — free)
pii-inspecta scan ./src --ai-remediate --ai-provider ollama

# With AI false positive filtering + posture analysis
pii-inspecta scan ./src --ai-filter --ai-analyze --ai-provider ollama

# With OpenAI
export OPENAI_API_KEY="sk-..."
pii-inspecta scan ./src --ai-remediate --ai-analyze --ai-provider openai

# With Amazon Bedrock
pii-inspecta scan ./src --ai-remediate --ai-analyze --ai-provider bedrock
```

## Installation

### From PyPI

```bash
pip install pii-inspecta
```

### From Source

```bash
git clone https://github.com/aisecuritytools-ai/pii-inspecta.git
cd pii-inspecta
pip install -e ".[dev]"

# For AWS Bedrock support:
pip install -e ".[ai]"
```

### Docker

```bash
docker run --rm -v $(pwd):/code pii-inspecta scan /code
```

## Usage

### Basic Scan

```bash
pii-inspecta scan ./src
```

### Configuration

Create a `.pii-inspecta.yml` in your project root:

```yaml
severity_threshold: medium
exclude_paths:
  - "tests/"
  - "vendor/"
  - "node_modules/"
languages:
  - java
  - kotlin
  - python
  - typescript
custom_pii_patterns:
  - name: "booking_reference"
    pattern: "booking[_-]?ref(erence)?"
    severity: high
```

### Output Formats

| Format   | Use Case                          |
|----------|-----------------------------------|
| terminal | Local development (default)       |
| json     | Custom integrations               |
| sarif    | GitHub Code Scanning, IDE plugins |

### CI/CD Integration

```yaml
# .github/workflows/pii-scan.yml
name: PII Scan
on: [pull_request]

jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-python@v5
        with:
          python-version: "3.12"
      - run: pip install pii-inspecta
      - run: pii-inspecta scan ./src --format sarif --output results.sarif
      - uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: results.sarif
```

## AI-Powered Analysis

PII-Inspecta includes optional AI capabilities that enhance detection quality and provide actionable guidance. AI features require no code changes — just add flags to your scan command.

### AI Providers

| Provider | Model | Cost | Setup |
|----------|-------|------|-------|
| **Ollama** | llama3.1 | Free | `brew install ollama && ollama pull llama3.1` |
| **OpenAI** | gpt-4o | ~$0.01/scan | `export OPENAI_API_KEY="sk-..."` |
| **Bedrock** | Claude Sonnet 4 | ~$0.01/scan | AWS credentials configured |

### AI Features

| Feature | Flag | What It Does |
|---------|------|--------------|
| **Remediation** | `--ai-remediate` | Generates context-specific code fixes for each finding |
| **False Positive Filter** | `--ai-filter` | LLM evaluates surrounding code to remove false positives |
| **Posture Analysis** | `--ai-analyze` | Executive summary with risk grade and prioritized action plan |

### Example: Full AI Scan

```bash
# Free, local AI (Ollama)
brew install ollama && ollama pull llama3.1
pii-inspecta scan ./src --ai-remediate --ai-filter --ai-analyze --ai-provider ollama

# OpenAI
export OPENAI_API_KEY="sk-..."
pii-inspecta scan ./src --ai-remediate --ai-filter --ai-analyze --ai-provider openai

# Amazon Bedrock
pii-inspecta scan ./src --ai-remediate --ai-filter --ai-analyze --ai-provider bedrock --ai-model us.anthropic.claude-sonnet-4-20250514-v1:0
```

### How AI Filtering Works

The false positive filter reads 3 lines above and below each finding, then asks the LLM:
- Is this test data / mock / fixture?
- Is this a schema definition, not runtime code?
- Is this redaction logic (the fix, not the problem)?

Findings classified as false positives with >70% confidence are removed from results.

---

## What Does It Detect?

| Category          | Examples                                                    |
|-------------------|-------------------------------------------------------------|
| Direct PII Logging | `log.info("User email: " + user.getEmail())`              |
| PII in Responses  | Returning SSN, passport numbers in API responses            |
| PII in Errors     | Stack traces containing user data                           |
| Credential Leaks  | Passwords, tokens in log statements                         |
| Health Data       | Medical record numbers, diagnoses in debug output           |
| Financial Data    | Credit card numbers, bank accounts in responses             |

## Severity Levels

- **Critical**: Direct exposure of highly sensitive PII (SSN, passwords, credit cards)
- **High**: PII in logs or responses (email, phone, address)
- **Medium**: Potentially sensitive data patterns
- **Low**: Informational findings

## Contributing

We welcome contributions! See [CONTRIBUTING.md](CONTRIBUTING.md) for guidelines.

## License

Apache 2.0 - see [LICENSE](LICENSE) for details.
