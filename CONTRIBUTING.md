# Contributing to PII-Inspecta

Thank you for your interest in contributing to PII-Inspecta! This document provides guidelines for contributing to the project.

## Getting Started

1. Fork the repository
2. Clone your fork locally
3. Create a virtual environment and install dev dependencies:

```bash
python -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
```

## Development Workflow

1. Create a feature branch from `main`
2. Make your changes
3. Run tests: `pytest`
4. Run linting: `ruff check src/ tests/`
5. Run type checking: `mypy src/`
6. Submit a pull request

## Adding Detection Rules

Detection rules live in `src/pii_inspecta/rules/`. Each language has its own module.

To add a new rule:

1. Identify the PII leakage pattern
2. Write a regex or AST-based detection
3. Add test cases (both positive and negative)
4. Document the rule in the rules catalog

## Code Style

- Follow PEP 8 (enforced by Ruff)
- Type annotations on all public functions
- Docstrings on modules, classes, and public methods

## Reporting Issues

- Use GitHub Issues for bug reports and feature requests
- Include steps to reproduce for bugs
- Provide sample code that triggers (or should trigger) detection

## Code of Conduct

Be respectful, constructive, and inclusive. We're all here to improve software security together.
