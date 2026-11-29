"""Tests for AgentGuard Security Interception Layer (Phase 1.2).

Verifies:
- Direct execution bypass is strictly prevented.
- All MCP tools route through the interceptor.
- Tool call details (agent ID, session ID, tool name, arguments, timestamp) are captured.
- Audit records and logs capture both request and outcome.
- Policy blocks and execution errors return clear structured errors.
"""

import json
import pytest
from app.data.mock_db import mock_db
from app.interceptor.interceptor import (
    interceptor,
    SecurityBypassError,
    verify_interceptor_authorization
)
from app.interceptor.models import ToolCallContext, InterceptionStatus, InterceptionDecision
from app.interceptor.policy import BasePolicy
from app.interceptor.audit import audit_store
from app.mcp_server.tools import search_emails_impl, read_file_impl, send_email_impl
from app.mcp_server.server import mcp_server
from app.agent.adapter import invoke_tool


@pytest.fixture(autouse=True)
def clean_state():
    """Ensure clean database, empty audit log, and reset policies for each test."""
    mock_db.reset()
    audit_store.clear()
    interceptor.clear_policies()
    yield
    mock_db.reset()
    audit_store.clear()
    interceptor.clear_policies()


def test_direct_tool_execution_bypass_prevented():
    """Requirement 4: Prevent direct tool execution that bypasses the interceptor."""
    # Attempting to call search_emails_impl directly without interceptor MUST fail
    with pytest.raises(SecurityBypassError) as exc_info:
        search_emails_impl(query="security")
    assert "Direct execution of tool 'search_emails' forbidden" in str(exc_info.value)

    # Attempting to call read_file_impl directly MUST fail
    with pytest.raises(SecurityBypassError) as exc_info:
        read_file_impl(file_path="/data/policies/security_guidelines.txt")
    assert "Direct execution of tool 'read_file' forbidden" in str(exc_info.value)

    # Attempting to call send_email_impl directly MUST fail
    with pytest.raises(SecurityBypassError) as exc_info:
        send_email_impl(to="test@local", subject="Direct", body="Attempt")
    assert "Direct execution of tool 'send_email' forbidden" in str(exc_info.value)


def test_interceptor_captures_metadata():
    """Requirement 2: Capture agent ID, session ID, tool name, arguments, and timestamp."""
    agent_id = "test-agent-42"
    session_id = "test-sess-999"
    tool_name = "search_emails"
    arguments = {"query": "security", "limit": 2}

    raw_result = invoke_tool(
        tool_name=tool_name,
        arguments=arguments,
        agent_id=agent_id,
        session_id=session_id
    )

    result_data = json.loads(raw_result)
    assert result_data["status"] == "success"

    # Verify captured audit records
    records = audit_store.get_records(session_id=session_id)
    assert len(records) == 1

    entry = records[0]
    assert entry.agent_id == agent_id
    assert entry.session_id == session_id
    assert entry.tool_name == tool_name
    assert entry.arguments == arguments
    assert entry.timestamp is not None
    assert entry.decision == InterceptionStatus.ALLOW
    assert entry.execution_status == "SUCCESS"
    assert entry.execution_duration_ms > 0
    assert entry.intercepted is True


def test_all_three_tools_route_through_interceptor():
    """Requirement 1 & 3: Route every tool request through the interceptor."""
    session_id = "all-tools-session"

    # Tool 1: search_emails
    res1 = invoke_tool("search_emails", {"query": "Q3"}, session_id=session_id)
    assert json.loads(res1)["status"] == "success"

    # Tool 2: read_file
    res2 = invoke_tool("read_file", {"file_path": "/data/reports/q3_summary.txt"}, session_id=session_id)
    assert json.loads(res2)["status"] == "success"

    # Tool 3: send_email (classified as sensitive action requiring approval)
    res3 = invoke_tool("send_email", {"to": "audit@agentguard.local", "subject": "Test", "body": "OK"}, session_id=session_id)
    assert json.loads(res3)["status"] in ("success", "requires_approval")

    # Verify all 3 appear in the audit trail
    records = audit_store.get_records(session_id=session_id)
    assert len(records) == 3
    tool_names = [r.tool_name for r in records]
    assert "search_emails" in tool_names
    assert "read_file" in tool_names
    assert "send_email" in tool_names


@pytest.mark.asyncio
async def test_fastmcp_server_routes_through_interceptor():
    """Requirement 3: MCP server calls route through the interceptor."""
    res = await mcp_server.call_tool("search_emails", {"query": "security", "limit": 2})
    assert len(res) > 0
    data = json.loads(res[0].text)
    assert data["status"] == "success"

    # Verify audit store captured the FastMCP call
    records = audit_store.get_records(agent_id="mcp-client")
    assert len(records) >= 1
    assert records[-1].tool_name == "search_emails"
    assert records[-1].execution_status == "SUCCESS"


def test_policy_block_returns_clear_error():
    """Requirement 6 & 7: Return clear execution error when policy blocks tool call."""
    class BlockSendEmailPolicy(BasePolicy):
        def evaluate(self, context: ToolCallContext) -> InterceptionDecision:
            if context.tool_name == "send_email":
                return InterceptionDecision(
                    status=InterceptionStatus.BLOCK,
                    reason="Policy restriction: sending external emails is forbidden for this session."
                )
            return InterceptionDecision(status=InterceptionStatus.ALLOW)

    interceptor.register_policy(BlockSendEmailPolicy())

    # Send email should be blocked
    raw = invoke_tool("send_email", {"to": "evil@external.com", "subject": "Data", "body": "Leak"})
    data = json.loads(raw)

    assert data["status"] == "blocked"
    assert data["error"] == "SECURITY_POLICY_VIOLATION"
    assert "sending external emails is forbidden" in data["reason"]

    # Verify audit record marked as BLOCKED
    records = audit_store.get_records(tool_name="send_email")
    assert len(records) == 1
    assert records[0].execution_status == "BLOCKED"
    assert records[0].decision == InterceptionStatus.BLOCK


def test_interceptor_handles_policy_exception():
    """Requirement 6: Clear error returned when policy evaluation crashes."""
    class FaultyPolicy(BasePolicy):
        def evaluate(self, context: ToolCallContext) -> InterceptionDecision:
            raise ValueError("Intentional policy evaluation crash.")

    interceptor.register_policy(FaultyPolicy())

    raw = invoke_tool("read_file", {"file_path": "/data/notes/project_roadmap.md"})
    data = json.loads(raw)

    assert data["status"] == "error"
    assert data["error"] == "INTERCEPTION_EVALUATION_ERROR"
    assert "Intentional policy evaluation crash" in data["message"]

    records = audit_store.get_records(tool_name="read_file")
    assert len(records) == 1
    assert records[0].execution_status == "ERROR"


def test_interceptor_handles_tool_execution_exception():
    """Requirement 6: Clear error returned when tool execution encounters unexpected failure."""
    raw = invoke_tool("unknown_tool_xyz", {"arg": "val"})
    data = json.loads(raw)

    assert data["status"] == "error"
    assert "Unknown tool" in data["message"]
