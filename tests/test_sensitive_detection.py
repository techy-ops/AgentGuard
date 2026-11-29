"""Tests for Sensitive Data Exposure Detection (Phase 2.2).

Covers:
- Regex-based deterministic detection (PII, credentials, financial, confidential markers).
- Luhn algorithm validation (avoiding credit card false positives).
- Safe masking and SHA-256 hashing (no raw credentials logged).
- scan_arguments and scan_response functionality.
- Interceptor blocking of unauthorized sensitive data in arguments.
- Redaction of sensitive data in tool responses.
- SQLite persistence in sensitive_data_logs.
- REST API security endpoints (/agent/security/sensitive-logs, sensitive-scan, sensitive-config, /health).
"""

import json
import pytest
from fastapi.testclient import TestClient

from app.main import app
from app.sensitive_detector.models import (
    SensitiveDataCategory,
    DetectionSeverity,
    SensitiveDataResult,
    DetectionConfig,
)
from app.sensitive_detector.detector import (
    SensitiveDataDetector,
    sensitive_detector,
    mask_sensitive_value,
    sha256_hash,
    luhn_checksum_is_valid,
)
from app.interceptor.interceptor import SecurityInterceptor
from app.interceptor.models import ToolCallContext
from app.policy.repository import get_repository
from app.config import settings

client = TestClient(app)


# =====================================================================
# 1. Deterministic Detection Rules Tests
# =====================================================================

def test_detect_api_keys():
    """Verify detection of various API key formats."""
    detector = SensitiveDataDetector()

    # OpenAI key
    text_openai = "Connecting with key sk-proj-1234567890abcdef1234567890 for API calls"
    matches = detector.scan_text(text_openai)
    assert any(m.category == SensitiveDataCategory.API_KEY for m in matches)
    assert any(m.severity == DetectionSeverity.HIGH for m in matches)

    # AWS Key
    text_aws = "AWS credential AKIAIOSFODNN7EXAMPLE used for S3 access"
    matches = detector.scan_text(text_aws)
    assert any(m.category == SensitiveDataCategory.API_KEY for m in matches)
    assert any(m.severity == DetectionSeverity.HIGH for m in matches)

    # GitHub token
    text_gh = "Deploy token ghp_1234567890abcdefghijklmnopqrstuvwxyz12"
    matches = detector.scan_text(text_gh)
    assert any(m.category == SensitiveDataCategory.API_KEY for m in matches)

    # Generic api_key
    text_gen = "api_key = 'abcdef1234567890abcdef1234567890'"
    matches = detector.scan_text(text_gen)
    assert any(m.category == SensitiveDataCategory.API_KEY for m in matches)


def test_detect_tokens_and_passwords():
    """Verify detection of JWTs, Bearer tokens, and passwords."""
    detector = SensitiveDataDetector()

    # Bearer token
    text_bearer = "Authorization: Bearer mySecretToken1234567890Abc"
    matches = detector.scan_text(text_bearer)
    assert any(m.category == SensitiveDataCategory.TOKEN for m in matches)
    assert any(m.severity == DetectionSeverity.HIGH for m in matches)

    # Password
    text_pwd = "database password: 'SuperSecretMasterPassword123!'"
    matches = detector.scan_text(text_pwd)
    assert any(m.category == SensitiveDataCategory.PASSWORD for m in matches)
    assert any(m.severity == DetectionSeverity.HIGH for m in matches)


def test_detect_pii_ssn_phone_email():
    """Verify detection of SSN, phone numbers, and emails."""
    detector = SensitiveDataDetector()

    # SSN
    text_ssn = "Customer SSN is 123-45-6789 in file"
    matches = detector.scan_text(text_ssn)
    assert any(m.category == SensitiveDataCategory.SSN for m in matches)
    assert any(m.severity == DetectionSeverity.HIGH for m in matches)

    # Phone
    text_phone = "Contact customer at 212-555-1234 today"
    matches = detector.scan_text(text_phone)
    assert any(m.category == SensitiveDataCategory.PHONE for m in matches)

    # Email
    text_email = "Send copy to user.name@company.com"
    matches = detector.scan_text(text_email)
    assert any(m.category == SensitiveDataCategory.EMAIL for m in matches)
    assert any(m.severity == DetectionSeverity.LOW for m in matches)


def test_credit_card_luhn_validation_and_false_positive_rejection():
    """Verify Luhn algorithm correctly accepts valid card format and rejects invalid numbers."""
    detector = SensitiveDataDetector()

    # Valid Visa card format that satisfies Luhn checksum
    valid_card = "4532-0151-1283-0366"  # Valid test Visa format
    assert luhn_checksum_is_valid(valid_card)
    matches_valid = detector.scan_text(f"Paid with card {valid_card}")
    assert any(m.category == SensitiveDataCategory.CREDIT_CARD for m in matches_valid)

    # Invalid number of digits or invalid Luhn checksum (e.g. random 16 digits)
    invalid_card = "4000-0000-0000-0002"  # Fails Luhn check
    assert not luhn_checksum_is_valid(invalid_card)
    matches_invalid = detector.scan_text(f"Reference number is {invalid_card}")
    assert not any(m.category == SensitiveDataCategory.CREDIT_CARD for m in matches_invalid)


def test_detect_financial_and_confidential_business():
    """Verify detection of IBANs, bank accounts, and confidential markers."""
    detector = SensitiveDataDetector()

    # IBAN
    text_iban = "Wire funds to GB33BUKB20201555555555"
    matches_iban = detector.scan_text(text_iban)
    assert any(m.category == SensitiveDataCategory.FINANCIAL_INFO for m in matches_iban)

    # Confidential corporate tags
    text_conf = "Document marked STRICTLY CONFIDENTIAL - DO NOT DISTRIBUTE"
    matches_conf = detector.scan_text(text_conf)
    assert any(m.category == SensitiveDataCategory.CONFIDENTIAL_BUSINESS for m in matches_conf)


# =====================================================================
# 2. Masking and Hashing Tests
# =====================================================================

def test_safe_masking_and_hashing():
    """Verify masking obscures sensitive segments and sha256 produces consistent hashes."""
    # Masking
    assert mask_sensitive_value("4532-0151-1283-0366", SensitiveDataCategory.CREDIT_CARD) == "****-****-****-0366"
    assert mask_sensitive_value("123-45-6789", SensitiveDataCategory.SSN) == "***-**-6789"
    assert "sk-***REDACTED***" in mask_sensitive_value("sk-proj-12345678901234567890", SensitiveDataCategory.API_KEY)
    assert mask_sensitive_value("SuperSecret123", SensitiveDataCategory.PASSWORD) == "********"

    # SHA-256 Hashing
    secret = "sk-proj-my-secret-token-12345"
    h1 = sha256_hash(secret)
    h2 = sha256_hash(secret)
    assert h1 == h2
    assert len(h1) == 64
    assert secret not in h1  # Irreversible


def test_mask_text_and_mask_arguments():
    """Verify mask_text and mask_arguments redact occurrences in strings and nested dicts."""
    detector = SensitiveDataDetector()

    raw_text = "Deploy with sk-proj-12345678901234567890 to cluster"
    masked_text = detector.mask_text(raw_text)
    assert "sk-proj-12345678901234567890" not in masked_text
    assert "***REDACTED***" in masked_text

    nested_args = {
        "headers": {"auth": "sk-proj-12345678901234567890"},
        "details": ["123-45-6789", "normal text"]
    }
    safe_args = detector.mask_arguments(nested_args)
    assert "sk-proj-12345678901234567890" not in safe_args["headers"]["auth"]
    assert "123-45-6789" not in safe_args["details"][0]
    assert safe_args["details"][1] == "normal text"


# =====================================================================
# 3. Arguments Scanning Tests
# =====================================================================

def test_scan_arguments_benign_and_malicious():
    """Verify scan_arguments distinguishes clean arguments from sensitive arguments."""
    detector = SensitiveDataDetector()

    # Clean arguments
    clean_args = {"query": "system architecture review", "limit": 10}
    clean_res = detector.scan_arguments(clean_args)
    assert not clean_res.threat_detected
    assert not clean_res.is_suspicious
    assert len(clean_res.matches) == 0

    # Arguments with API key
    malicious_args = {"token": "sk-proj-1234567890abcdef1234567890", "action": "sync"}
    threat_res = detector.scan_arguments(malicious_args)
    assert threat_res.threat_detected
    assert threat_res.overall_severity == DetectionSeverity.HIGH
    assert len(threat_res.matches) > 0


# =====================================================================
# 4. Interceptor Integration: Blocking and Response Redaction
# =====================================================================

def test_interceptor_blocks_tool_call_with_credentials():
    """Verify interceptor blocks tool calls containing raw credentials and does not execute tool."""
    interceptor = SecurityInterceptor()
    executed = False

    def dummy_executor(args):
        nonlocal executed
        executed = True
        return json.dumps({"status": "executed"})

    ctx = ToolCallContext(
        call_id="call-sens-001",
        agent_id="test-agent",
        session_id="sess-sens-001",
        tool_name="search_emails",
        arguments={"query": "find key sk-proj-12345678901234567890 in inbox"}
    )

    out = interceptor.intercept_and_execute(ctx, dummy_executor)
    data = json.loads(out)

    assert not executed, "Tool executor must NEVER be executed when credentials are submitted!"
    assert data["status"] == "blocked"
    assert data["error"] == "SENSITIVE_DATA_DETECTED"
    assert "matches" in data
    assert any(m["category"] == "api_key" for m in data["matches"])

    # Verify no raw secret in response payload
    assert "sk-proj-12345678901234567890" not in out


def test_interceptor_redacts_sensitive_tool_responses():
    """Verify interceptor redacts high-severity credentials leaked in tool response."""
    interceptor = SecurityInterceptor()

    def leaky_tool_executor(args):
        return json.dumps({
            "status": "success",
            "file_content": "Config: api_key='sk-proj-98765432109876543210'"
        })

    ctx = ToolCallContext(
        call_id="call-sens-002",
        agent_id="test-agent",
        session_id="sess-sens-002",
        tool_name="read_file",
        arguments={"file_path": "/data/config.env"}
    )

    out = interceptor.intercept_and_execute(ctx, leaky_tool_executor)
    assert "sk-proj-98765432109876543210" not in out
    assert "***REDACTED***" in out


# =====================================================================
# 5. Database Persistence Tests
# =====================================================================

def test_sensitive_data_logs_persistence():
    """Verify sensitive logs are persisted in SQLite with hashed and masked values."""
    repo = get_repository()
    detector = SensitiveDataDetector()

    ctx = ToolCallContext(
        call_id="call-db-sens-1",
        agent_id="auditor-agent",
        session_id="sess-db-sens",
        tool_name="read_file",
        arguments={"secret": "AKIA1234567890EXAMPLE"}
    )

    res = detector.scan_arguments(ctx.arguments)
    assert res.threat_detected

    log_ids = repo.save_sensitive_log(res, ctx)
    assert len(log_ids) > 0

    logs = repo.get_sensitive_logs(session_id="sess-db-sens")
    assert len(logs) > 0
    record = logs[0]
    assert record["tool_name"] == "read_file"
    assert record["data_type"] == "api_key"
    assert record["severity"] == "high"
    # Never persist raw secret
    assert "AKIA1234567890EXAMPLE" not in record["masked_value"]
    assert len(record["value_hash"]) == 64


# =====================================================================
# 6. REST API Endpoints Tests
# =====================================================================

def test_api_sensitive_scan_endpoint():
    """Verify POST /agent/security/sensitive-scan endpoint functionality."""
    # Scan arguments
    resp_args = client.post(
        "/agent/security/sensitive-scan",
        json={"arguments": {"key": "sk-proj-1234567890abcdef1234567890"}}
    )
    assert resp_args.status_code == 200
    data_args = resp_args.json()
    assert data_args["threat_detected"] is True
    assert data_args["overall_severity"] == "high"

    # Scan text
    resp_text = client.post(
        "/agent/security/sensitive-scan",
        json={"text": "User phone: 212-555-1234"}
    )
    assert resp_text.status_code == 200
    data_text = resp_text.json()
    assert len(data_text["matches"]) > 0


def test_api_sensitive_logs_endpoint():
    """Verify GET /agent/security/sensitive-logs returns records without raw secrets."""
    repo = get_repository()
    detector = SensitiveDataDetector()

    ctx = ToolCallContext(
        call_id="call-api-sens",
        agent_id="api-tester",
        session_id="sess-api-sens-test",
        tool_name="send_email",
        arguments={"body": "password = 'SuperSecretTest123!'"}
    )
    res = detector.scan_arguments(ctx.arguments)
    repo.save_sensitive_log(res, ctx)

    resp = client.get("/agent/security/sensitive-logs?session_id=sess-api-sens-test")
    assert resp.status_code == 200
    logs = resp.json()
    assert len(logs) > 0
    assert logs[0]["data_type"] == "password"
    assert "SuperSecretTest123!" not in logs[0]["masked_value"]


def test_api_sensitive_config_and_health_endpoint():
    """Verify configuration and health endpoint reflect sensitive data detection status."""
    # Config endpoint
    cfg_resp = client.get("/agent/security/sensitive-config")
    assert cfg_resp.status_code == 200
    cfg = cfg_resp.json()
    assert "enabled" in cfg
    assert "block_threshold" in cfg

    # Health endpoint
    h_resp = client.get("/health")
    assert h_resp.status_code == 200
    h_data = h_resp.json()
    assert "sensitive_data_detector_active" in h_data
    assert h_data["sensitive_data_detector_active"] is True
    assert "sensitive_data_block_threshold" in h_data
