"""API integration tests for AgentGuard FastAPI endpoints."""

import pytest
from fastapi.testclient import TestClient
from app.main import app
from app.data.mock_db import mock_db
from app.interceptor.audit import audit_store

client = TestClient(app)


@pytest.fixture(autouse=True)
def reset_db_and_audit():
    mock_db.reset()
    audit_store.clear()
    yield
    mock_db.reset()
    audit_store.clear()


def test_root_endpoint():
    """Verify root / returns gateway summary."""
    response = client.get("/")
    assert response.status_code == 200
    data = response.json()
    assert data["name"] == "AgentGuard Security Gateway"


def test_health_endpoint():
    """Verify /health returns system status and interceptor status."""
    response = client.get("/health")
    assert response.status_code == 200
    data = response.json()
    assert data["status"] == "healthy"
    assert data["interceptor_active"] is True
    assert data["available_tools_count"] == 3
    assert set(data["available_tools"]) == {"search_emails", "read_file", "send_email"}


def test_get_tools_endpoint():
    """Verify /agent/tools provides metadata and argument schemas."""
    response = client.get("/agent/tools")
    assert response.status_code == 200
    tools = response.json()
    assert len(tools) == 3

    tool_names = {t["name"] for t in tools}
    assert tool_names == {"search_emails", "read_file", "send_email"}

    # Verify JSON schema is present for each tool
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


def test_agent_run_send_email():
    """Verify POST /agent/run executes send_email tool with interception."""
    payload = {
        "prompt": "Send email to audit@agentguard.local with system status",
        "session_id": "sess-send-email"
    }
    response = client.post("/agent/run", json=payload)
    assert response.status_code == 200

    data = response.json()
    assert data["status"] == "success"
    assert len(data["tools_executed"]) == 1
    assert data["tools_executed"][0]["tool_name"] == "send_email"
    assert "sent-" in data["tools_executed"][0]["output"]

    # Verify audit store
    audit_resp = client.get("/agent/audit-logs?session_id=sess-send-email")
    assert audit_resp.status_code == 200
    assert len(audit_resp.json()) == 1


def test_agent_run_validation_empty_prompt():
    """Verify POST /agent/run validates empty prompts."""
    payload = {"prompt": "   "}
    response = client.post("/agent/run", json=payload)
    assert response.status_code == 422
