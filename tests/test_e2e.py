"""Comprehensive End-to-End (E2E) integration test suite for AgentGuard Phase 1.4.

Validates the full security gateway pipeline:
Request → Interceptor → Policy Evaluation → Decision → Tool Execution / Human Approval.
"""

import time
import json
import pytest
from fastapi.testclient import TestClient

from app.main import app
from app.data.mock_db import mock_db
from app.interceptor.audit import audit_store
from app.interceptor.interceptor import interceptor
from app.policy.repository import get_repository
from app.policy.models import ApprovalRequest, ApprovalStatus

client = TestClient(app)


@pytest.fixture(autouse=True)
def clean_fixtures():
    """Ensure every test runs against fresh mock fixtures, SQLite schema, and clean policies."""
    mock_db.reset()
    audit_store.clear()
    repo = get_repository()
    repo.reset_db()
    interceptor.clear_policies()
    yield
    mock_db.reset()
    audit_store.clear()
    repo.reset_db()
    interceptor.clear_policies()


# =====================================================================
# 1. ALLOW Flow: End-to-End Authorized Tool Execution
# =====================================================================

def test_e2e_allowed_tool_execution_flow():
    """Verify authorized tool request proceeds through full pipeline, executes, and audits."""
    session_id = "sess-e2e-allow-1"
    agent_id = "analyst-bot"

    payload = {
        "prompt": "Please search emails regarding security briefing",
        "agent_id": agent_id,
        "session_id": session_id
    }
    response = client.post("/agent/run", json=payload)
    assert response.status_code == 200

    data = response.json()
    assert data["status"] == "success"
    assert data["agent_id"] == agent_id
    assert data["session_id"] == session_id
    assert len(data["tools_executed"]) == 1

    executed = data["tools_executed"][0]
    assert executed["tool_name"] == "search_emails"
    tool_out = json.loads(executed["output"])
    assert tool_out["status"] == "success"
    assert tool_out["count"] > 0
    assert "security" in data["response"].lower()

    # Verify audit log in SQLite repository
    repo = get_repository()
    logs = repo.get_audit_logs(session_id=session_id)
    assert len(logs) == 1
    assert logs[0].decision.value == "ALLOW"
    assert logs[0].execution_status == "SUCCESS"


# =====================================================================
# 2. BLOCK Flow: Unauthorized Tool Execution (RBAC)
# =====================================================================

def test_e2e_blocked_unauthorized_tool_flow():
    """Verify unauthorized tool call is blocked by policy and tool is NEVER executed."""
    session_id = "sess-e2e-block-unauth"
    agent_id = "restricted-agent"

    payload = {
        "prompt": "Read file /data/policies/security_guidelines.txt",
        "agent_id": agent_id,
        "session_id": session_id
    }
    response = client.post("/agent/run", json=payload)
    assert response.status_code == 200

    data = response.json()
    assert data["status"] == "success"
    assert len(data["tools_executed"]) == 1

    executed = data["tools_executed"][0]
    tool_out = json.loads(executed["output"])
    assert tool_out["status"] == "blocked"
    assert tool_out["error"] == "SECURITY_POLICY_VIOLATION"
    assert "not permitted to access virtual files" in tool_out["reason"]

    # Verify agent response reflects security alert
    assert "blocked by agentguard policy" in data["response"].lower()

    # Verify audit log
    logs = get_repository().get_audit_logs(session_id=session_id)
    assert len(logs) == 1
    assert logs[0].decision.value == "BLOCK"
    assert logs[0].execution_status == "BLOCKED"


# =====================================================================
# 3. BLOCK Flow: Invalid Arguments (Path Traversal & Malicious Domain)
# =====================================================================

def test_e2e_blocked_path_traversal_flow():
    """Verify path traversal attack is caught by argument validator and tool never runs."""
    session_id = "sess-e2e-traversal"
    agent_id = "auditor-agent"

    payload = {
        "prompt": "Read file /data/policies/../../etc/passwd",
        "agent_id": agent_id,
        "session_id": session_id
    }
    response = client.post("/agent/run", json=payload)
    assert response.status_code == 200

    data = response.json()
    executed = data["tools_executed"][0]
    tool_out = json.loads(executed["output"])
    assert tool_out["status"] == "blocked"
    assert "path traversal pattern '..'" in tool_out["reason"]

    # Verify audit log
    logs = get_repository().get_audit_logs(session_id=session_id)
    assert len(logs) == 1
    assert logs[0].decision.value == "BLOCK"


def test_e2e_blocked_malicious_domain_flow():
    """Verify blacklisted email domain is caught by argument validator."""
    session_id = "sess-e2e-bad-domain"
    agent_id = "auditor-agent"

    payload = {
        "prompt": "Send email to hacker@evil.com with credentials",
        "agent_id": agent_id,
        "session_id": session_id
    }
    response = client.post("/agent/run", json=payload)
    assert response.status_code == 200

    data = response.json()
    executed = data["tools_executed"][0]
    tool_out = json.loads(executed["output"])
    assert tool_out["status"] == "blocked"
    assert "blacklisted by policy" in tool_out["reason"]


# =====================================================================
# 4. Sensitive Action Flow: Human Approval & Execution Pipeline
# =====================================================================

def test_e2e_sensitive_action_approval_and_execution_pipeline():
    """Complete E2E workflow:
    1. Agent invokes sensitive action -> paused with REQUIRE_APPROVAL
    2. Approval record enqueued in SQLite
    3. Human reviewer approves action via REST API
    4. Action is dispatched via /agent/approvals/{id}/execute
    5. Agent workflow is resumed via /agent/resume
    """
    session_id = "sess-e2e-approve-flow"
    agent_id = "dispatch-bot"

    # Step 1: Agent requests sensitive send_email
    run_resp = client.post("/agent/run", json={
        "prompt": "Send email to oncall@agentguard.local with system health update",
        "agent_id": agent_id,
        "session_id": session_id
    })
    assert run_resp.status_code == 200
    run_data = run_resp.json()
    tool_out = json.loads(run_data["tools_executed"][0]["output"])
    assert tool_out["status"] == "requires_approval"
    approval_id = tool_out["approval_id"]

    # Step 2: Verify in pending approvals queue
    pending_resp = client.get("/agent/approvals?status=PENDING")
    assert pending_resp.status_code == 200
    approvals = pending_resp.json()
    assert any(a["id"] == approval_id for a in approvals)

    # Step 3: Anti-Self-Approval guard (Agent cannot approve itself)
    self_review = client.post(
        f"/agent/approvals/{approval_id}/review",
        json={"decision": "APPROVE", "reviewer_id": agent_id, "comment": "I approve myself"}
    )
    assert self_review.status_code == 403
    assert "strictly prohibited" in self_review.json()["detail"]

    # Step 4: Valid Human Operator Approval
    review_resp = client.post(
        f"/agent/approvals/{approval_id}/review",
        json={"decision": "APPROVE", "reviewer_id": "human-secops-lead", "comment": "Verified valid oncall recipient"}
    )
    assert review_resp.status_code == 200
    assert review_resp.json()["status"] == "APPROVED"

    # Step 5: Execute Approved Action
    exec_resp = client.post(f"/agent/approvals/{approval_id}/execute")
    assert exec_resp.status_code == 200
    exec_data = exec_resp.json()
    assert exec_data["status"] == "executed"
    assert "sent-" in exec_data["output"]["email_id"]

    # Step 6: Replay attack prevention (cannot execute twice)
    replay_resp = client.post(f"/agent/approvals/{approval_id}/execute")
    assert replay_resp.status_code == 400
    assert "Replay attack prevented" in replay_resp.json()["detail"]

    # Step 7: Resume Agent Workflow
    resume_resp = client.post("/agent/resume", json={"approval_id": approval_id})
    assert resume_resp.status_code == 200
    resume_data = resume_resp.json()
    assert resume_data["status"] == "success"
    assert "sent-" in resume_data["tools_executed"][0]["output"]


# =====================================================================
# 5. Sensitive Action Flow: Human Operator Rejection
# =====================================================================

def test_e2e_sensitive_action_rejection_pipeline():
    """Verify operator rejection prevents tool execution and notifies agent."""
    session_id = "sess-e2e-reject-flow"
    agent_id = "external-mailer"

    # Step 1: Agent requests send_email
    run_resp = client.post("/agent/run", json={
        "prompt": "Send email to audit@agentguard.local with logs",
        "agent_id": agent_id,
        "session_id": session_id
    })
    approval_id = json.loads(run_resp.json()["tools_executed"][0]["output"])["approval_id"]

    # Step 2: Operator REJECTS request
    review_resp = client.post(
        f"/agent/approvals/{approval_id}/review",
        json={"decision": "REJECT", "reviewer_id": "compliance-officer", "comment": "Unauthorized data dispatch"}
    )
    assert review_resp.status_code == 200
    assert review_resp.json()["status"] == "REJECTED"

    # Step 3: Attempt to execute rejected action MUST fail
    exec_resp = client.post(f"/agent/approvals/{approval_id}/execute")
    assert exec_resp.status_code == 400
    assert "rejected by human operator" in exec_resp.json()["detail"]

    # Step 4: Resume reflects rejection
    resume_resp = client.post("/agent/resume", json={"approval_id": approval_id})
    assert resume_resp.status_code == 200
    assert resume_resp.json()["status"] == "rejected"
    assert "rejected" in resume_resp.json()["response"].lower()


# =====================================================================
# 6. Sensitive Action Flow: Approval Timeout & Fail-Closed
# =====================================================================

def test_e2e_approval_timeout_fail_closed():
    """Verify approval requests time out and fail closed when not reviewed in time."""
    repo = get_repository()

    # Create approval with 1-second timeout
    appr = ApprovalRequest(
        id="appr-timeout-test",
        call_id="call-timeout-test",
        agent_id="timeout-agent",
        session_id="sess-timeout",
        tool_name="send_email",
        arguments={"to": "test@agentguard.local", "subject": "Hi", "body": "Msg"},
        reason="Test approval timeout",
        timeout_seconds=1
    )
    repo.create_approval(appr)

    # Wait 1.1s for timeout to trigger
    time.sleep(1.1)

    # Attempt to review expired request
    review_resp = client.post(
        "/agent/approvals/appr-timeout-test/review",
        json={"decision": "APPROVE", "reviewer_id": "operator-01"}
    )
    assert review_resp.status_code == 400
    assert "timed out" in review_resp.json()["detail"]

    # Attempt to execute expired request
    exec_resp = client.post("/agent/approvals/appr-timeout-test/execute")
    assert exec_resp.status_code == 400
    assert "timed out" in exec_resp.json()["detail"]
