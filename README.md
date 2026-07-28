# PII-Inspecta

> Detect PII data leakage in your codebase before it reaches production.

PII-Inspecta is an open-source static analysis tool that scans your source code for patterns that leak Personally Identifiable Information (PII) through logs, API responses, error messages, and debug output.

## Why?

PII leakage is one of the most common privacy violations in software. Developers inadvertently log sensitive data, expose it in error responses, or include it in debug output. PII-Inspecta catches these issues early in the development lifecycle.

## Features

- Pattern-based detection of PII leakage across multiple languages
- Supports Java, Kotlin, Python, TypeScript, and JavaScript
- Detects PII in logging statements, API responses, error handlers, and debug output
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
