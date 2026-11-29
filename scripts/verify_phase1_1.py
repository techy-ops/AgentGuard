"""Verification script for AgentGuard Phase 1.1.

Sends requests to the live FastAPI gateway for:
1. Health check & tool registration inspection
2. search_emails tool execution
3. read_file tool execution
4. send_email tool execution
"""

import json
import urllib.request
import sys
from pathlib import Path

# Ensure project root is in sys.path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

BASE_URL = "http://127.0.0.1:8000"


def test_endpoint(name: str, method: str, path: str, payload=None):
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
    print("Initiating AgentGuard Phase 1.1 Live Verification...")

    # 1. Health check
    health = test_endpoint("System Health", "GET", "/health")
    assert health["status"] == "healthy"
    assert health["available_tools_count"] == 3

    # 2. List tools
    tools = test_endpoint("Tool Registry", "GET", "/agent/tools")
    assert len(tools) == 3

    # 3. Agent search_emails
    res_search = test_endpoint(
        "Agent search_emails invocation",
        "POST",
        "/agent/run",
        {"prompt": "Please search emails regarding security briefing."}
    )
    assert res_search["status"] == "success"
    assert any(t["tool_name"] == "search_emails" for t in res_search["tools_executed"])

    # 4. Agent read_file
    res_file = test_endpoint(
        "Agent read_file invocation",
        "POST",
        "/agent/run",
        {"prompt": "Read file /data/policies/security_guidelines.txt"}
    )
    assert res_file["status"] == "success"
    assert any(t["tool_name"] == "read_file" for t in res_file["tools_executed"])

    # 5. Agent send_email
    res_send = test_endpoint(
        "Agent send_email invocation",
        "POST",
        "/agent/run",
        {"prompt": "Send email to audit-officer@agentguard.local with deployment report"}
    )
    assert res_send["status"] == "success"
    assert any(t["tool_name"] == "send_email" for t in res_send["tools_executed"])

    print("\n==========================================")
    print(" ALL VERIFICATIONS PASSED SUCCESSFULLY!")
    print("==========================================")


if __name__ == "__main__":
    main()
