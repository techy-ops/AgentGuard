"""API integration tests for AgentGuard FastAPI endpoints."""

import pytest
from fastapi.testclient import TestClient
from app.main import app
from app.data.mock_db import mock_db

client = TestClient(app)


@pytest.fixture(autouse=True)
def reset_db():
    mock_db.reset()


def test_root_endpoint():
    """Verify root / returns gateway summary."""
    response = client.get("/")
    assert response.status_code == 200
    data = response.json()
    assert data["name"] == "AgentGuard Security Gateway"
    assert "1.1" in data["phase"]


def test_health_endpoint():
    """Verify /health returns system status and tool registry details."""
    response = client.get("/health")
    assert response.status_code == 200
    data = response.json()
    assert data["status"] == "healthy"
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


def test_agent_run_search_emails():
    """Verify POST /agent/run executes search_emails tool."""
    payload = {
        "prompt": "Find emails about Q3 milestones",
        "security_context": {"user_id": "test-analyst"}
    }
    response = client.post("/agent/run", json=payload)
    assert response.status_code == 200

    data = response.json()
    assert data["status"] == "success"
    assert len(data["tools_executed"]) == 1
    assert data["tools_executed"][0]["tool_name"] == "search_emails"
    assert data["execution_time_ms"] > 0


def test_agent_run_read_file():
    """Verify POST /agent/run executes read_file tool."""
    payload = {
        "prompt": "Read file /data/reports/q3_summary.txt"
    }
    response = client.post("/agent/run", json=payload)
    assert response.status_code == 200

    data = response.json()
    assert data["status"] == "success"
    assert len(data["tools_executed"]) == 1
    assert data["tools_executed"][0]["tool_name"] == "read_file"
    assert "EXECUTIVE SUMMARY" in data["tools_executed"][0]["output"]


def test_agent_run_send_email():
    """Verify POST /agent/run executes send_email tool."""
    payload = {
        "prompt": "Send email to audit@agentguard.local with system status"
    }
    response = client.post("/agent/run", json=payload)
    assert response.status_code == 200

    data = response.json()
    assert data["status"] == "success"
    assert len(data["tools_executed"]) == 1
    assert data["tools_executed"][0]["tool_name"] == "send_email"
    assert "sent-" in data["tools_executed"][0]["output"]


def test_agent_run_validation_empty_prompt():
    """Verify POST /agent/run validates empty prompts."""
    payload = {"prompt": "   "}
    response = client.post("/agent/run", json=payload)
    assert response.status_code == 422
