"""API integration tests for AgentGuard FastAPI endpoints."""

import pytest
from fastapi.testclient import TestClient
from app.main import app
from app.data.mock_db import mock_db
from app.interceptor.audit import audit_store
from app.policy.repository import get_repository
from app.interceptor.interceptor import interceptor

client = TestClient(app)


@pytest.fixture(autouse=True)
def reset_db_and_audit():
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


def test_root_endpoint():
    """Verify root / returns gateway summary."""
    response = client.get("/")
    assert response.status_code == 200
    data = response.json()
    assert data["name"] == "AgentGuard Security Gateway"


def test_health_endpoint():
    """Verify /health returns system status and policy engine status."""
    response = client.get("/health")
    assert response.status_code == 200
    data = response.json()
    assert data["status"] == "healthy"
    assert data["interceptor_active"] is True
    assert data["policy_engine_active"] is True
    assert data["policies_count"] > 0
    assert data["available_tools_count"] == 3


def test_get_tools_endpoint():
    """Verify /agent/tools provides metadata and argument schemas."""
    response = client.get("/agent/tools")
    assert response.status_code == 200
    tools = response.json()
    assert len(tools) == 3

    tool_names = {t["name"] for t in tools}
    assert tool_names == {"search_emails", "read_file", "send_email"}

    for t in tools:
        assert "properties" in t["args_schema"]


def test_agent_run_search_emails_and_audit():
    """Verify POST /agent/run executes search_emails and populates audit logs."""
    session_id = "sess-api-test-01"
    agent_id = "test-agent-alpha"

    payload = {
        "prompt": "Find emails about Q3 milestones",
        "agent_id": agent_id,
        "session_id": session_id,
        "security_context": {"user_id": "test-analyst"}
    }
    response = client.post("/agent/run", json=payload)
    assert response.status_code == 200

    data = response.json()
    assert data["status"] == "success"
    assert data["agent_id"] == agent_id
    assert data["session_id"] == session_id
    assert len(data["tools_executed"]) == 1
    assert data["tools_executed"][0]["tool_name"] == "search_emails"
    assert data["execution_time_ms"] > 0

    # Query audit logs via API
    audit_resp = client.get(f"/agent/audit-logs?session_id={session_id}")
    assert audit_resp.status_code == 200
    logs = audit_resp.json()
    assert len(logs) == 1
    assert logs[0]["agent_id"] == agent_id
    assert logs[0]["session_id"] == session_id
    assert logs[0]["tool_name"] == "search_emails"
    assert logs[0]["decision"] == "ALLOW"
    assert logs[0]["execution_status"] == "SUCCESS"


def test_agent_run_read_file():
    """Verify POST /agent/run executes read_file tool with interception."""
    payload = {
        "prompt": "Read file /data/reports/q3_summary.txt",
        "session_id": "sess-read-file"
    }
    response = client.post("/agent/run", json=payload)
    assert response.status_code == 200

    data = response.json()
    assert data["status"] == "success"
    assert len(data["tools_executed"]) == 1
    assert data["tools_executed"][0]["tool_name"] == "read_file"
    assert "EXECUTIVE SUMMARY" in data["tools_executed"][0]["output"]

    # Verify audit store
    audit_resp = client.get("/agent/audit-logs?session_id=sess-read-file")
    assert audit_resp.status_code == 200
    assert len(audit_resp.json()) == 1


def test_agent_run_send_email_preauthorized():
    """Verify POST /agent/run executes send_email when pre-authorized."""
    payload = {
        "prompt": "Send email to audit@agentguard.local with system status",
        "agent_id": "admin-agent",
        "session_id": "sess-send-email-preauth"
    }
    response = client.post("/agent/run", json=payload)
    assert response.status_code == 200

    data = response.json()
    assert data["status"] == "success"
    assert len(data["tools_executed"]) == 1
    assert data["tools_executed"][0]["tool_name"] == "send_email"
    assert "sent-" in data["tools_executed"][0]["output"]


def test_agent_run_send_email_requires_approval():
    """Verify POST /agent/run sensitive tool triggers REQUIRE_APPROVAL for standard agents."""
    agent_id = "bot-sales-01"
    session_id = "sess-approval-api"
    payload = {
        "prompt": "Send email to lead@agentguard.local with proposal",
        "agent_id": agent_id,
        "session_id": session_id
    }
    response = client.post("/agent/run", json=payload)
    assert response.status_code == 200

    data = response.json()
    assert data["status"] == "success"
    executed = data["tools_executed"][0]
    assert executed["tool_name"] == "send_email"
    assert "requires_approval" in executed["output"]

    # Query approvals API
    appr_resp = client.get("/agent/approvals?status=PENDING")
    assert appr_resp.status_code == 200
    approvals = appr_resp.json()
    assert len(approvals) >= 1
    appr = approvals[0]
    assert appr["agent_id"] == agent_id
    assert appr["tool_name"] == "send_email"
    assert appr["status"] == "PENDING"

    # Rule: Agent cannot approve its own action
    self_review = client.post(
        f"/agent/approvals/{appr['id']}/review",
        json={"decision": "APPROVE", "reviewer_id": agent_id, "comment": "I approve myself"}
    )
    assert self_review.status_code == 403
    assert "strictly prohibited from approving their own" in self_review.json()["detail"]

    # Valid human operator approval
    human_review = client.post(
        f"/agent/approvals/{appr['id']}/review",
        json={"decision": "APPROVE", "reviewer_id": "human-sec-lead", "comment": "Authorized by SecOps"}
    )
    assert human_review.status_code == 200
    assert human_review.json()["status"] == "APPROVED"
    assert human_review.json()["reviewer_id"] == "human-sec-lead"


def test_policies_crud_endpoints():
    """Verify policy management REST endpoints."""
    # 1. List initial policies
    resp = client.get("/agent/policies")
    assert resp.status_code == 200
    assert len(resp.json()) > 0

    # 2. Add custom policy
    create_payload = {
        "agent_id": "intern-bot",
        "tool_name": "search_emails",
        "decision": "BLOCK",
        "reason": "Interns cannot search executive mailboxes."
    }
    create_resp = client.post("/agent/policies", json=create_payload)
    assert create_resp.status_code == 201
    created = create_resp.json()
    assert created["agent_id"] == "intern-bot"
    assert created["decision"] == "BLOCK"

    # 3. Verify in list
    filtered_resp = client.get("/agent/policies?agent_id=intern-bot")
    assert filtered_resp.status_code == 200
    assert any(p["id"] == created["id"] for p in filtered_resp.json())

    # 4. Delete policy
    del_resp = client.delete(f"/agent/policies/{created['id']}")
    assert del_resp.status_code == 200


def test_agent_run_validation_empty_prompt():
    """Verify POST /agent/run validates empty prompts."""
    payload = {"prompt": "   "}
    response = client.post("/agent/run", json=payload)
    assert response.status_code == 422
