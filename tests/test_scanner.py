"""Tests for the PII-Inspecta scanner engine."""

import tempfile
from pathlib import Path

import pytest

from pii_inspecta.models import ScanConfig, Severity
from pii_inspecta.scanner import Scanner


@pytest.fixture
def temp_dir():
    """Create a temporary directory for test files."""
    with tempfile.TemporaryDirectory() as tmpdir:
        yield Path(tmpdir)


def write_file(directory: Path, filename: str, content: str) -> Path:
    """Helper to write a test file."""
    file_path = directory / filename
    file_path.write_text(content)
    return file_path


class TestScannerBasic:
    """Basic scanner functionality tests."""

    def test_scan_empty_directory(self, temp_dir: Path):
        config = ScanConfig(target_path=temp_dir)
        scanner = Scanner(config=config)
        result = scanner.scan()
        assert result.total_findings == 0
        assert result.files_scanned == 0

    def test_scan_nonexistent_path(self):
        config = ScanConfig(target_path=Path("/nonexistent/path"))
        scanner = Scanner(config=config)
        result = scanner.scan()
        assert len(result.errors) == 1

    def test_scan_clean_file(self, temp_dir: Path):
        write_file(temp_dir, "clean.py", "x = 1 + 2\nprint('hello world')\n")
        config = ScanConfig(target_path=temp_dir)
        scanner = Scanner(config=config)
        result = scanner.scan()
        assert result.total_findings == 0
        assert result.files_scanned == 1


class TestLoggingDetection:
    """Tests for PII detection in logging statements."""

    def test_detect_email_in_java_log(self, temp_dir: Path):
        code = 'logger.info("User email: " + user.getEmail());'
        write_file(temp_dir, "Service.java", code)
        config = ScanConfig(target_path=temp_dir)
        scanner = Scanner(config=config)
        result = scanner.scan()
        assert result.total_findings >= 1
        assert any(f.rule_id == "LOG-001" for f in result.findings)

    def test_detect_password_in_python_log(self, temp_dir: Path):
        code = 'logger.debug(f"Login attempt with password: {password}")'
        write_file(temp_dir, "auth.py", code)
        config = ScanConfig(target_path=temp_dir)
        scanner = Scanner(config=config)
        result = scanner.scan()
        assert result.total_findings >= 1
        assert any(f.rule_id == "LOG-002" for f in result.findings)

    def test_detect_ssn_in_log(self, temp_dir: Path):
        code = 'LOG.error("Validation failed for SSN: " + user.getSsn());'
        write_file(temp_dir, "Validator.java", code)
        config = ScanConfig(target_path=temp_dir)
        scanner = Scanner(config=config)
        result = scanner.scan()
        assert result.total_findings >= 1
        assert any(f.rule_id == "LOG-004" for f in result.findings)

    def test_detect_credit_card_in_log(self, temp_dir: Path):
        code = 'logger.info("Processing card_number: " + cardNumber);'
        write_file(temp_dir, "Payment.java", code)
        config = ScanConfig(target_path=temp_dir)
        scanner = Scanner(config=config)
        result = scanner.scan()
        assert result.total_findings >= 1
        assert any(f.rule_id == "LOG-005" for f in result.findings)

    def test_detect_phone_in_log(self, temp_dir: Path):
        code = 'log.warn("Customer phone_number: " + customer.getPhone());'
        write_file(temp_dir, "Notify.java", code)
        config = ScanConfig(target_path=temp_dir)
        scanner = Scanner(config=config)
        result = scanner.scan()
        assert result.total_findings >= 1
        assert any(f.rule_id == "LOG-003" for f in result.findings)

    def test_detect_pii_in_print_statement(self, temp_dir: Path):
        code = 'print(f"User email is: {user.email}")'
        write_file(temp_dir, "debug.py", code)
        config = ScanConfig(target_path=temp_dir)
        scanner = Scanner(config=config)
        result = scanner.scan()
        assert result.total_findings >= 1
        assert any(f.rule_id == "LOG-008" for f in result.findings)

    def test_detect_pii_in_console_log(self, temp_dir: Path):
        code = 'console.log("User password:", user.password);'
        write_file(temp_dir, "debug.ts", code)
        config = ScanConfig(target_path=temp_dir)
        scanner = Scanner(config=config)
        result = scanner.scan()
        assert result.total_findings >= 1
        assert any(f.rule_id == "LOG-009" for f in result.findings)


class TestResponseDetection:
    """Tests for PII detection in API responses."""

    def test_detect_email_in_response(self, temp_dir: Path):
        code = 'response.body["email_address"] = user.email;'
        write_file(temp_dir, "controller.ts", code)
        config = ScanConfig(target_path=temp_dir)
        scanner = Scanner(config=config)
        result = scanner.scan()
        assert result.total_findings >= 1
        assert any(f.rule_id == "RESP-001" for f in result.findings)

    def test_detect_ssn_in_response(self, temp_dir: Path):
        code = 'res.json({ ssn: customer.socialSecurity });'
        write_file(temp_dir, "api.js", code)
        config = ScanConfig(target_path=temp_dir)
        scanner = Scanner(config=config)
        result = scanner.scan()
        assert result.total_findings >= 1

    def test_detect_pii_in_exception(self, temp_dir: Path):
        code = 'throw new Error("Invalid email: " + user.email);'
        write_file(temp_dir, "service.ts", code)
        config = ScanConfig(target_path=temp_dir)
        scanner = Scanner(config=config)
        result = scanner.scan()
        assert result.total_findings >= 1
        assert any(f.rule_id == "ERR-001" for f in result.findings)


class TestSeverityFilter:
    """Tests for severity threshold filtering."""

    def test_filter_below_threshold(self, temp_dir: Path):
        # This should produce a MEDIUM finding (LOG-006 date of birth)
        code = 'logger.info("User date_of_birth: " + dob);'
        write_file(temp_dir, "User.java", code)
        config = ScanConfig(target_path=temp_dir, severity_threshold=Severity.HIGH)
        scanner = Scanner(config=config)
        result = scanner.scan()
        # Should be filtered out because MEDIUM < HIGH
        assert all(f.severity >= Severity.HIGH for f in result.findings)


class TestLanguageFilter:
    """Tests for language filtering."""

    def test_filter_by_language(self, temp_dir: Path):
        # Write files in two languages
        write_file(temp_dir, "Service.java", 'logger.info("email: " + email);')
        write_file(temp_dir, "app.py", 'logger.info(f"email: {email}")')

        # Only scan Java
        config = ScanConfig(target_path=temp_dir, include_languages=["java"])
        scanner = Scanner(config=config)
        result = scanner.scan()
        assert result.files_scanned == 1
