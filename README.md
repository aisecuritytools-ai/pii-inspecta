<p align="center">
  <img src="https://img.shields.io/badge/🔍_AI_Powered-PII_Inspecta-FF3366?style=for-the-badge&labelColor=000000" alt="PII-Inspecta"/>
</p>

<p align="center">
  <strong>Detect PII data leakage in your codebase — before it reaches production</strong>
</p>

<p align="center">
  <img src="https://img.shields.io/badge/Python-3.9+-3776AB?style=flat-square&logo=python&logoColor=white" alt="Python"/>
  <img src="https://img.shields.io/badge/Java-Kotlin-ED8B00?style=flat-square&logo=openjdk&logoColor=white" alt="Java"/>
  <img src="https://img.shields.io/badge/TypeScript-JavaScript-3178C6?style=flat-square&logo=typescript&logoColor=white" alt="TypeScript"/>
  <img src="https://img.shields.io/badge/Ollama-Local_Free-000000?style=flat-square&logo=ollama&logoColor=white" alt="Ollama"/>
  <img src="https://img.shields.io/badge/OpenAI-GPT--4o-412991?style=flat-square&logo=openai&logoColor=white" alt="OpenAI"/>
  <img src="https://img.shields.io/badge/Bedrock-Claude_4-FF9900?style=flat-square&logo=amazonaws&logoColor=white" alt="Bedrock"/>
  <img src="https://img.shields.io/badge/SARIF-GitHub_Code_Scanning-181717?style=flat-square&logo=github&logoColor=white" alt="SARIF"/>
  <img src="https://img.shields.io/badge/Docker-Ready-2496ED?style=flat-square&logo=docker&logoColor=white" alt="Docker"/>
  <img src="https://img.shields.io/badge/License-Apache_2.0-green?style=flat-square" alt="License"/>
</p>

<p align="center">
  <a href="#-architecture">Architecture</a> •
  <a href="#-detection-rules">Detection Rules</a> •
  <a href="#-ai-powered-analysis">AI Analysis</a> •
  <a href="#-enterprise-edition">Enterprise</a>
</p>

---

> 💡 **Free & open-source.** For the enterprise edition with advanced features, contact **ai.security.tools@gmail.com**

---

## What is PII-Inspecta?

Point it at your codebase, and PII-Inspecta automatically:

1. **Detects PII in logs** — email, password, SSN, credit card, phone in logging statements
2. **Catches PII in API responses** — sensitive data exposed in JSON response bodies
3. **Flags PII in errors** — stack traces and exception messages containing user data
4. **Spots PII in console output** — print/console.log statements with sensitive fields
5. **Identifies PII in string interpolation** — f-strings, template literals with user objects
6. **🤖 AI Remediation** — LLM generates context-specific code fixes for each finding
7. **🤖 AI False Positive Filter** — LLM evaluates context to remove test data / mock matches
8. **🤖 AI Posture Analysis** — LLM summarizes overall PII risk with regulatory mapping

All in one command. JSON + SARIF + terminal reports. Actionable fix for every finding.

---

## ⚡ Quick Start

```bash
# Install
git clone https://github.com/aisecuritytools-ai/pii-inspecta.git
cd pii-inspecta
pip install -e .

# Run basic scan
pii-inspecta scan ./src

# With AI analysis (requires Ollama running locally — free)
pii-inspecta scan ./src --ai-remediate --ai-analyze --ai-provider ollama

# With AI false positive filtering
pii-inspecta scan ./src --ai-filter --ai-remediate --ai-provider ollama

# With OpenAI
export OPENAI_API_KEY="sk-..."
pii-inspecta scan ./src --ai-remediate --ai-analyze --ai-provider openai

# With Amazon Bedrock
pii-inspecta scan ./src --ai-remediate --ai-analyze --ai-provider bedrock
```

**No cloud account needed?** Use Ollama — runs 100% locally, completely free:
```bash
brew install ollama && ollama pull llama3.1
pii-inspecta scan ./src --ai-remediate --ai-filter --ai-analyze --ai-provider ollama
```

---

## 🎯 Features

| Feature | Description |
|---------|-------------|
| 📧 **Email Detection** | Catches email addresses in logs, responses, errors |
| 🔑 **Password/Credential Leaks** | Passwords, tokens, secrets in log statements |
| 💳 **Credit Card Detection** | Card numbers in logs and API responses |
| 🆔 **SSN/National ID** | Social security numbers, national IDs in any output |
| 📱 **Phone Number Leaks** | Phone/mobile numbers in logging |
| 🏥 **Health Data (HIPAA)** | Medical records, diagnoses, patient IDs |
| 🛂 **Passport Numbers** | Travel document numbers in responses |
| 🤖 **AI Remediation** | LLM generates context-specific code fixes per finding |
| 🧠 **AI False Positive Filter** | LLM evaluates surrounding code to remove noise |
| 📊 **AI Posture Analysis** | Executive summary with risk grade + regulatory mapping |
| 🏠 **Multi-Provider AI** | Ollama (free/local), OpenAI, Amazon Bedrock |
| 📄 **SARIF Output** | GitHub Code Scanning integration |
| 📋 **JSON Reports** | Machine-readable output for CI/CD pipelines |
| 🐳 **Docker Ready** | Multi-arch container (amd64/arm64) |
| ⚙️ **CI/CD Ready** | GitHub Actions workflow included |
| 🌍 **Multi-Language** | Java, Kotlin, Python, TypeScript, JavaScript |

---

## 📋 Usage

```
pii-inspecta [OPTIONS] COMMAND [ARGS]

Commands:
  scan    Scan a directory or file for PII data leakage
  rules   List all available detection rules

Scan Options:
  PATH                          Target directory or file (default: .)
  -s, --severity [critical|high|medium|low]
                                Minimum severity threshold (default: low)
  -f, --format [terminal|json|sarif]
                                Output format (default: terminal)
  -o, --output PATH             Write output to file
  -e, --exclude TEXT            Glob patterns to exclude (repeatable)
  -l, --language TEXT           Only scan these languages (repeatable)
  --ai-remediate                Enable AI-powered remediation
  --ai-analyze                  Enable AI security posture analysis
  --ai-filter                   Enable AI false positive filtering
  --ai-provider [ollama|openai|bedrock]
                                AI provider (default: ollama)
  --ai-model TEXT               AI model ID (auto-detected if not set)
```

---

## 📊 Example Output

<details>
<summary><strong>Click to see terminal output</strong></summary>

```
PII-Inspecta Scan Results

  Findings Summary
┏━━━━━━━━━━┳━━━━━━━┓
┃ Severity ┃ Count ┃
┡━━━━━━━━━━╇━━━━━━━┩
│ Critical │     2 │
│ High     │     5 │
│ Medium   │     1 │
│ Low      │     0 │
└──────────┴───────┘

  CRITICAL LOG-002 Password in Log Statement
    src/auth/LoginService.java:45:12
    logger.debug("Login attempt with password: " + password);
    Fix: Never log passwords or credentials, even in debug mode

  HIGH LOG-001 Email in Log Statement
    src/user/UserService.java:89:5
    logger.info("User email: " + user.getEmail());
    Fix: Use a masked/redacted representation instead of raw email

  HIGH RESP-001 Email in API Response
    src/api/UserController.java:123:20
    response.body["email_address"] = user.email;
    Fix: Use a DTO/serializer that excludes or masks email in the response

Files scanned: 47
Total findings: 8
```

</details>

<details>
<summary><strong>Click to see JSON report</strong></summary>

```json
{
  "summary": {
    "files_scanned": 47,
    "total_findings": 8,
    "critical": 2,
    "high": 5,
    "medium": 1,
    "low": 0
  },
  "findings": [
    {
      "file": "src/auth/LoginService.java",
      "line": 45,
      "column": 12,
      "rule_id": "LOG-002",
      "rule_name": "Password in Log Statement",
      "severity": "critical",
      "pii_category": "password",
      "leakage_context": "logging",
      "message": "Critical PII leakage: password logged directly",
      "suggestion": "Never log passwords or credentials, even in debug mode"
    }
  ]
}
```

</details>

<details>
<summary><strong>Click to see AI remediation output</strong></summary>

```
╭──── AI-Powered Remediation ────╮
│                                 │
│  LOG-002 — src/auth/Login...:45 │
│                                 │
│  Root Cause: Debug logging      │
│  includes raw password value    │
│  which will persist in log      │
│  aggregators.                   │
│                                 │
│  Fix:                           │
│  1. Remove password from log    │
│  2. Log only "login attempt     │
│     for user: {username}"       │
│  3. Add log redaction filter    │
│                                 │
│  Code Example:                  │
│  // BEFORE:                     │
│  logger.debug("Login with       │
│    password: " + password);     │
│                                 │
│  // AFTER:                      │
│  logger.debug("Login attempt    │
│    for user: {}", username);    │
│                                 │
│  Regulatory Impact:             │
│  GDPR Art.32, PCI-DSS Req 3.4  │
╰─────────────────────────────────╯
```

</details>

---

## 🏗️ Architecture

```
src/pii_inspecta/
├── cli.py              # CLI entry point (Click + Rich)
├── scanner.py          # Core scanning engine
├── models.py           # Data models (Finding, ScanResult, Config)
├── formatters.py       # Output: terminal, JSON, SARIF
├── ai_analyzer.py      # 🤖 AI remediation, filtering & posture
└── rules/
    ├── base.py         # Rule & RuleRegistry base classes
    ├── logging_rules.py    # 10 rules for PII in logs/print/console
    └── response_rules.py   # 7 rules for PII in responses/errors

tests/
└── test_scanner.py     # 15 unit tests
```

**How it works:**
1. Scanner recursively walks target directory, detects language by extension
2. Each file is checked against language-appropriate rules (regex patterns)
3. Matches are scored by severity and PII category
4. **🤖 AI Filter** — LLM evaluates surrounding context to remove false positives
5. **🤖 AI Remediation** — LLM generates specific code fix for each finding
6. **🤖 AI Posture** — LLM summarizes overall PII risk + regulatory exposure
7. Results output as terminal (Rich), JSON, or SARIF (GitHub Code Scanning)

---

## 🔐 Detection Rules

| Rule ID | Name | Severity | Category |
|---------|------|----------|----------|
| LOG-001 | Email in Log Statement | High | email |
| LOG-002 | Password in Log Statement | Critical | password |
| LOG-003 | Phone Number in Log Statement | High | phone |
| LOG-004 | SSN in Log Statement | Critical | ssn |
| LOG-005 | Credit Card in Log Statement | Critical | credit_card |
| LOG-006 | Date of Birth in Log Statement | Medium | date_of_birth |
| LOG-007 | Address in Log Statement | Medium | address |
| LOG-008 | PII in Print Statement | High | generic_pii |
| LOG-009 | PII in Console Output | High | generic_pii |
| LOG-010 | Health Data in Log Statement | Critical | health_data |
| RESP-001 | Email in API Response | High | email |
| RESP-002 | SSN in API Response | Critical | ssn |
| RESP-003 | Credit Card in API Response | Critical | credit_card |
| RESP-004 | Full User Object in Response | Medium | generic_pii |
| RESP-005 | Passport Number in Response | Critical | passport |
| ERR-001 | PII in Exception/Error Message | High | generic_pii |
| ERR-002 | PII in String Template | Medium | generic_pii |

---

## ⚙️ Supported AI Models

| Provider | Model | Cost | Setup |
|----------|-------|------|-------|
| **Ollama** | llama3.1 | Free | `brew install ollama && ollama pull llama3.1` |
| **OpenAI** | gpt-4o | ~$0.01/scan | `export OPENAI_API_KEY="sk-..."` |
| **Bedrock** | Claude Sonnet 4 | ~$0.01/scan | AWS credentials configured |

---

## 🔧 Configuration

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

---

## 🚀 CI/CD Integration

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

---

## 📚 Documentation

| Doc | Description |
|-----|-------------|
| [Contributing](CONTRIBUTING.md) | How to contribute rules and features |
| [Detection Rules](#-detection-rules) | All 17 built-in rules explained |
| [AI Analysis](#-supported-ai-models) | AI provider setup guide |

---

## 🗺️ Roadmap

- [x] CLI with JSON/SARIF/terminal reports
- [x] 17 detection rules (logging + API response + errors)
- [x] Multi-language support (Java, Kotlin, Python, TypeScript, JS)
- [x] AI remediation (Ollama, OpenAI, Bedrock)
- [x] AI false positive filtering
- [x] AI posture analysis
- [x] Docker support
- [x] GitHub Actions CI/CD
- [ ] AST-based detection (beyond regex)
- [ ] Custom rule authoring DSL
- [ ] PDF executive reports
- [ ] VS Code extension
- [ ] Pre-commit hook integration
- [ ] Slack/Teams notifications
- [ ] REST API wrapper
- [ ] Web dashboard

---

## 💼 Enterprise Edition

The open-source version is a **fully functional** PII leakage scanner. The Enterprise Edition adds production-grade capabilities for privacy teams:

| | Open Source | Enterprise |
|---|:---:|:---:|
| Pattern-based PII detection (17 rules) | ✅ | ✅ |
| Java, Kotlin, Python, TypeScript, JS | ✅ | ✅ |
| SARIF + JSON + terminal output | ✅ | ✅ |
| AI remediation (Ollama/OpenAI/Bedrock) | ✅ | ✅ |
| AI false positive filtering | ✅ | ✅ |
| AI posture analysis | ✅ | ✅ |
| Docker multi-arch support | ✅ | ✅ |
| GitHub Actions CI/CD | ✅ | ✅ |
| Static fix suggestions | ✅ | ✅ |
| AST-based deep analysis | — | ✅ |
| Custom rule authoring (YAML DSL) | — | ✅ |
| Go, Rust, C#, Ruby, PHP support | — | ✅ |
| Data flow analysis (taint tracking) | — | ✅ |
| GDPR/CCPA/HIPAA compliance reports | — | ✅ |
| PCI-DSS cardholder data scan | — | ✅ |
| Scheduled scanning (cron/webhook) | — | ✅ |
| Slack/Teams/PagerDuty notifications | — | ✅ |
| JIRA/ServiceNow ticket creation | — | ✅ |
| PDF executive reports | — | ✅ |
| Multi-tenant web dashboard | — | ✅ |
| VS Code / IntelliJ extensions | — | ✅ |
| REST API for programmatic access | — | ✅ |
| Historical trend analysis | — | ✅ |
| SSO integration (OIDC/SAML) | — | ✅ |
| Role-based access control | — | ✅ |
| On-premise deployment | — | ✅ |
| Priority support & SLA | — | ✅ |

<p align="center">
  <br/>
  📧 <strong>ai.security.tools@gmail.com</strong><br/>
  Custom deployment • On-premise • Volume licensing • Integration support
</p>

---

<p align="center">
  <sub>Apache 2.0 License • Built for privacy engineers, by security engineers</sub>
</p>
