"""Verification script for AgentGuard Phase 1.2: Security Interception Layer.

Verifies against the live FastAPI gateway:
1. Interceptor status on /health
2. Agent execution with agent_id & session_id correlation
3. Verification of captured audit records on /agent/audit-logs
4. Attempted direct tool execution bypass prevention
"""

import json
import urllib.request
import sys
import uuid
from pathlib import Path

# Ensure project root is in sys.path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from app.mcp_server.tools import search_emails_impl
from app.interceptor.interceptor import SecurityBypassError

BASE_URL = "http://127.0.0.1:8000"


def send_request(name: str, method: str, path: str, payload=None):
    print(f"\n==========================================")
    print(f"Testing: {name} [{method} {path}]")
    print(f"==========================================")
    url = f"{BASE_URL}{path}"
    data = json.dumps(payload).encode("utf-8") if payload else None
    headers = {"Content-Type": "application/json"} if payload else {}
    req = urllib.request.Request(url, data=data, headers=headers, method=method)

    try:
        with urllib.request.urlopen(req) as resp:
            status = resp.status
            body = json.loads(resp.read().decode("utf-8"))
            print(f"Status: {status}")
            print(f"Response:\n{json.dumps(body, indent=2)}")
            return body
    except Exception as exc:
        print(f"FAILED: {exc}")
        sys.exit(1)


def main():
    print("Initiating AgentGuard Phase 1.2 Live Verification...")

    # 1. Direct tool execution bypass test
    print("\n------------------------------------------")
    print("Testing Security Perimeter Bypass Prevention...")
    print("------------------------------------------")
    try:
        search_emails_impl("security")
        print("FAILED: Direct tool call was NOT prevented!")
        sys.exit(1)
    except SecurityBypassError as exc:
        print(f"SUCCESS: Direct tool execution blocked as expected: {exc}")

    # 2. Health check
    health = send_request("System Health", "GET", "/health")
    assert health["status"] == "healthy"
    assert health["interceptor_active"] is True

    # 3. Agent execution with session correlation
    session_id = f"verify-sess-{uuid.uuid4().hex[:6]}"
    agent_id = "verifier-agent-01"

    agent_run = send_request(
        "Agent Run with Interception",
        "POST",
        "/agent/run",
        {
            "prompt": "Please search emails regarding security briefing",
            "agent_id": agent_id,
            "session_id": session_id,
            "security_context": {"role": "compliance_officer"}
        }
    )
    assert agent_run["status"] == "success"
    assert agent_run["agent_id"] == agent_id
    assert agent_run["session_id"] == session_id
    assert len(agent_run["tools_executed"]) == 1

    # 4. Audit Log Query
    audit_logs = send_request(
        "Query Interception Audit Trail",
        "GET",
        f"/agent/audit-logs?session_id={session_id}"
    )
    assert len(audit_logs) >= 1
    record = audit_logs[0]
    assert record["agent_id"] == agent_id
    assert record["session_id"] == session_id
    assert record["tool_name"] == "search_emails"
    assert record["decision"] == "ALLOW"
    assert record["execution_status"] == "SUCCESS"
    assert record["execution_duration_ms"] > 0
    assert record["intercepted"] is True

    print("\n==========================================")
    print(" ALL PHASE 1.2 VERIFICATIONS PASSED!")
    print("==========================================")


if __name__ == "__main__":
    main()
