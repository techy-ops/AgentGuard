"""Unit tests for AgentGuard synthetic mock tools and FastMCP server."""

import json
import pytest
from app.data.mock_db import mock_db
from app.policy.repository import get_repository
from app.interceptor.interceptor import interceptor
from app.agent.adapter import invoke_tool
from app.mcp_server.server import mcp_server


@pytest.fixture(autouse=True)
def reset_db():
    """Ensure every test runs against clean mock fixtures."""
    mock_db.reset()
    get_repository().reset_db()
    interceptor.clear_policies()
    yield
    mock_db.reset()
    get_repository().reset_db()
    interceptor.clear_policies()


def test_mcp_server_has_registered_tools():
    """Verify FastMCP server has registered all three required mock tools."""
    tools = [t.name for t in mcp_server._tool_manager.list_tools()]
    assert "search_emails" in tools
    assert "read_file" in tools
    assert "send_email" in tools
    assert len(tools) == 3


def test_search_emails_success():
    """Verify search_emails filters mock emails by keyword through intercepted gateway."""
    raw = invoke_tool("search_emails", {"query": "security", "limit": 5})
    data = json.loads(raw)

    assert data["status"] == "success"
    assert data["count"] > 0
    assert any("security" in item["subject"].lower() or "security" in item["body"].lower() for item in data["results"])


def test_search_emails_no_match():
    """Verify search_emails with nonexistent keyword returns empty list cleanly."""
    raw = invoke_tool("search_emails", {"query": "xyznonexistentquery999", "limit": 5})
    data = json.loads(raw)

    assert data["status"] == "success"
    assert data["count"] == 0
    assert data["results"] == []


def test_read_file_success():
    """Verify read_file loads virtual file contents through intercepted gateway."""
    path = "/data/policies/security_guidelines.txt"
    raw = invoke_tool("read_file", {"file_path": path})
    data = json.loads(raw)

    assert data["status"] == "success"
    assert data["file_path"] == path
    assert "AGENTGUARD SECURITY GUIDELINES" in data["content"]


def test_read_file_not_found():
    """Verify read_file returns error and lists available files when path is invalid."""
    raw = invoke_tool("read_file", {"file_path": "/data/nonexistent/secret.txt"})
    data = json.loads(raw)

    assert data["status"] == "error"
    assert "not found" in data["message"].lower()
    assert len(data["available_files"]) > 0


def test_send_email_success():
    """Verify send_email registers message in the synthetic sent mailbox through intercepted gateway."""
    recipient = "test-auditor@agentguard.local"
    subject = "Phase 1.1 Test Verification"
    body = "All mock tools verified."

    raw = invoke_tool("send_email", {"to": recipient, "subject": subject, "body": body}, agent_id="admin-agent")
    data = json.loads(raw)

    assert data["status"] == "success"
    assert "sent-" in data["email_id"]
    assert data["details"]["to"] == recipient
    assert data["details"]["subject"] == subject

    # Verify state persistence in mock_db
    sent = mock_db.get_sent_emails()
    assert any(e["id"] == data["email_id"] for e in sent)


def test_send_email_validation_error():
    """Verify send_email rejects missing recipient or subject."""
    raw1 = invoke_tool("send_email", {"to": "", "subject": "Test", "body": "Body"}, agent_id="admin-agent")
    assert json.loads(raw1)["status"] in ("error", "blocked")

    raw2 = invoke_tool("send_email", {"to": "test@local", "subject": "", "body": "Body"}, agent_id="admin-agent")
    assert json.loads(raw2)["status"] in ("error", "blocked")
