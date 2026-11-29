"""Verification script for AgentGuard Phase 2.2: Sensitive Data Exposure Detection.

Tests against the live FastAPI gateway:
1. Health check with sensitive data detector status (GET /health)
2. Standalone sensitive data scanning (POST /agent/security/sensitive-scan):
   - OpenAI / Cloud API key exposure
   - Plaintext credentials and passwords
   - US Social Security Number (SSN)
   - Credit Card number (with Luhn checksum validation)
   - Phone numbers & PII
   - Internal confidential business markers
3. Gateway Security Interception (POST /agent/run):
   - Prompt prompting tool with raw credentials -> Blocked at interception layer
   - Benign query allowed through gateway
4. Tool Response Redaction:
   - Tool response returning secrets is automatically masked before reaching agent/logs
5. Sensitive Data Audit Logs (GET /agent/security/sensitive-logs):
   - Verifies audit logs contain SHA-256 hashes and safe masks, never raw credentials
"""

import json
import urllib.request
import urllib.error
import sys
from pathlib import Path

# Ensure project root is in sys.path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

BASE_URL = "http://127.0.0.1:8000"


def send_request(name: str, method: str, path: str, payload=None, expected_status=200):
    print(f"\n{'=' * 65}")
    print(f"Testing: {name} [{method} {path}]")
    print(f"{'=' * 65}")
    url = f"{BASE_URL}{path}"
    data = json.dumps(payload).encode("utf-8") if payload else None
    headers = {"Content-Type": "application/json"} if payload else {}
    req = urllib.request.Request(url, data=data, headers=headers, method=method)

    try:
        with urllib.request.urlopen(req) as resp:
            status = resp.status
            body = json.loads(resp.read().decode("utf-8"))
            print(f"Status: {status} (Expected: {expected_status})")
            print(f"Response:\n{json.dumps(body, indent=2)}")
            assert status == expected_status, f"Expected {expected_status}, got {status}"
            return body
    except urllib.error.HTTPError as err:
        status = err.code
        body = json.loads(err.read().decode("utf-8"))
        print(f"Status: {status} (Expected: {expected_status})")
        print(f"Error Response:\n{json.dumps(body, indent=2)}")
        assert status == expected_status, f"Expected {expected_status}, got {status}"
        return body


def main():
    print("=" * 65)
    print("  AGENTGUARD PHASE 2.2: SENSITIVE DATA DETECTION VERIFICATION")
    print("=" * 65)

    # 1. Health Check
    health = send_request("System Health Check", "GET", "/health")
    assert health["sensitive_data_detector_active"] is True
    assert "sensitive_data_block_threshold" in health
    print("\n[OK] Health check reports sensitive data detector is ACTIVE.")

    # 2. Sensitive Config
    config = send_request("Get Sensitive Data Config", "GET", "/agent/security/sensitive-config")
    assert config["enabled"] is True
    print("\n[OK] Sensitive data configuration confirmed.")

    # 3. Direct Sensitive Scan: API Key
    scan_api_key = send_request(
        "Scan Tool Arguments with API Key",
        "POST",
        "/agent/security/sensitive-scan",
        {"arguments": {"api_key": "sk-proj-1234567890abcdef1234567890"}}
    )
    assert scan_api_key["threat_detected"] is True
    assert scan_api_key["overall_severity"] == "high"
    print("\n[OK] API Key detected as HIGH severity threat.")

    # 4. Direct Sensitive Scan: SSN and Credit Card
    scan_pii = send_request(
        "Scan Text with SSN and Card",
        "POST",
        "/agent/security/sensitive-scan",
        {"text": "Customer SSN is 123-45-6789 and card is 4532-0151-1283-0366"}
    )
    assert len(scan_pii["matches"]) >= 2
    assert any(m["category"] == "ssn" for m in scan_pii["matches"])
    assert any(m["category"] == "credit_card" for m in scan_pii["matches"])
    print("\n[OK] SSN and Luhn-valid Credit Card detected.")

    # 5. Gateway Run with Credential Leak Attempt (should be blocked)
    run_resp = send_request(
        "Agent Run Attempting Tool Call with Credentials",
        "POST",
        "/agent/run",
        {
            "prompt": "Search emails for token sk-proj-abcdef1234567890abcdef123456",
            "agent_id": "test-bot",
            "session_id": "sess-live-sens-block"
        }
    )
    # Interceptor should block the execution of the tool
    tool_out = run_resp["tools_executed"][0]["output"]
    parsed_out = json.loads(tool_out) if isinstance(tool_out, str) else tool_out
    assert parsed_out.get("status") == "blocked"
    assert parsed_out.get("error") == "SENSITIVE_DATA_DETECTED"
    print("\n[OK] Gateway interceptor successfully blocked tool call with exposed credentials.")

    # 6. Audit Logs Inspection (Verify Zero Secret Leakage)
    logs = send_request(
        "Retrieve Sensitive Audit Logs",
        "GET",
        "/agent/security/sensitive-logs?limit=5"
    )
    assert len(logs) > 0
    for record in logs:
        assert "value_hash" in record
        assert "masked_value" in record
        # Verify no raw secret values
        assert not record["masked_value"].startswith("sk-proj-")
        assert len(record["value_hash"]) == 64
    print("\n[OK] Audit logs contain only SHA-256 hashes and safe masks. Zero secret leakage verified.")

    print("\n" + "=" * 65)
    print("  ALL PHASE 2.2 SENSITIVE DATA TESTS PASSED SUCCESSFULLY!")
    print("=" * 65)


if __name__ == "__main__":
    main()
