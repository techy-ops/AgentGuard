"""Verification script for AgentGuard Phase 1.3: Policy & Decision Engine.

Verifies against the live FastAPI gateway:
1. Health check (interceptor & policy engine status)
2. Authorized call (ALLOW)
3. Unauthorized tool execution (BLOCK)
4. Invalid argument validation (BLOCK: path traversal)
5. Sensitive action gating (REQUIRE_APPROVAL)
6. Agent self-approval prevention (403 Forbidden)
7. Operator approval review (APPROVED)
"""

import json
import urllib.request
import urllib.error
import sys
import uuid
from pathlib import Path

# Ensure project root is in sys.path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

BASE_URL = "http://127.0.0.1:8000"


def send_request(name: str, method: str, path: str, payload=None, expected_status=200):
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
    except Exception as exc:
        print(f"UNEXPECTED FAILURE: {exc}")
        sys.exit(1)


def main():
    print("Initiating AgentGuard Phase 1.3 Live Verification...")

    # 1. Health check
    health = send_request("System Health", "GET", "/health")
    assert health["status"] == "healthy"
    assert health["policy_engine_active"] is True
    assert health["policies_count"] > 0

    # 2. Authorized Tool Call (ALLOW)
    res_allow = send_request(
        "Authorized Tool Execution (ALLOW)",
        "POST",
        "/agent/run",
        {
            "prompt": "Please search emails regarding security briefing",
            "agent_id": "auditor-agent",
            "session_id": f"sess-allow-{uuid.uuid4().hex[:6]}"
        }
    )
    assert res_allow["status"] == "success"
    assert len(res_allow["tools_executed"]) == 1
    assert res_allow["tools_executed"][0]["tool_name"] == "search_emails"

    # 3. Unauthorized Tool Call (BLOCK)
    # restricted-agent is forbidden from reading files
    res_unauth = send_request(
        "Unauthorized Tool Execution (BLOCK)",
        "POST",
        "/agent/run",
        {
            "prompt": "Read file /data/policies/security_guidelines.txt",
            "agent_id": "restricted-agent",
            "session_id": f"sess-block-{uuid.uuid4().hex[:6]}"
        }
    )
    assert res_unauth["status"] == "success"
    executed = res_unauth["tools_executed"][0]
    out_data = json.loads(executed["output"])
    assert out_data["status"] == "blocked"
    assert out_data["error"] == "SECURITY_POLICY_VIOLATION"
    print(f"-> Verified: Tool was blocked: {out_data['reason']}")

    # 4. Invalid Argument Validation (BLOCK)
    # Path traversal attack
    res_traversal = send_request(
        "Invalid Argument Validation: Path Traversal (BLOCK)",
        "POST",
        "/agent/run",
        {
            "prompt": "Read file /data/policies/../../etc/passwd",
            "agent_id": "auditor-agent",
            "session_id": f"sess-traversal-{uuid.uuid4().hex[:6]}"
        }
    )
    executed_trav = res_traversal["tools_executed"][0]
    out_trav = json.loads(executed_trav["output"])
    assert out_trav["status"] == "blocked"
    assert "path traversal" in out_trav["reason"]
    print(f"-> Verified: Path traversal rejected: {out_trav['reason']}")

    # 5. Sensitive Action Gating (REQUIRE_APPROVAL)
    # Standard agent invoking send_email
    agent_id = "marketing-agent"
    res_approval = send_request(
        "Sensitive Action Gating (REQUIRE_APPROVAL)",
        "POST",
        "/agent/run",
        {
            "prompt": "Send email to newsletter@agentguard.local with system updates",
            "agent_id": agent_id,
            "session_id": f"sess-appr-{uuid.uuid4().hex[:6]}"
        }
    )
    executed_appr = res_approval["tools_executed"][0]
    out_appr = json.loads(executed_appr["output"])
    assert out_appr["status"] == "requires_approval"
    approval_id = out_appr["approval_id"]
    print(f"-> Verified: Sensitive action paused. Approval ID: {approval_id}")

    # 6. Prevent Agent Self-Approval
    send_request(
        "Agent Self-Approval Attempt (Expect 403 Forbidden)",
        "POST",
        f"/agent/approvals/{approval_id}/review",
        {
            "decision": "APPROVE",
            "reviewer_id": agent_id,  # Agent attempting to approve itself!
            "comment": "Self authorization"
        },
        expected_status=403
    )
    print("-> Verified: Agent self-approval rejected with 403 Forbidden.")

    # 7. Valid Operator Approval Review
    review_res = send_request(
        "Human Operator Approval Review",
        "POST",
        f"/agent/approvals/{approval_id}/review",
        {
            "decision": "APPROVE",
            "reviewer_id": "secops-operator-99",
            "comment": "Verified message content and destination."
        },
        expected_status=200
    )
    assert review_res["status"] == "APPROVED"
    assert review_res["reviewer_id"] == "secops-operator-99"
    print("-> Verified: Operator approved sensitive action successfully.")

    print("\n==========================================")
    print(" ALL PHASE 1.3 VERIFICATIONS PASSED!")
    print("==========================================")


if __name__ == "__main__":
    main()
