"""Integration tests for LangGraph agent, tool adapter, and interceptor hook."""

import json
import pytest
from app.data.mock_db import mock_db
from app.policy.repository import get_repository
from app.interceptor.interceptor import interceptor
from app.agent.adapter import (
    get_langchain_tools,
    invoke_tool,
    set_security_interceptor
)
from app.agent.graph import run_agent


@pytest.fixture(autouse=True)
def reset_db_and_interceptor():
    mock_db.reset()
    get_repository().reset_db()
    interceptor.clear_policies()
    set_security_interceptor(None)
    yield
    mock_db.reset()
    get_repository().reset_db()
    interceptor.clear_policies()
    set_security_interceptor(None)


def test_tool_adapter_langchain_tools():
    """Verify adapter produces three valid LangChain StructuredTool instances."""
    tools = get_langchain_tools()
    assert len(tools) == 3
    tool_names = [t.name for t in tools]
    assert "search_emails" in tool_names
    assert "read_file" in tool_names
    assert "send_email" in tool_names


def test_security_interceptor_hook():
    """Verify that a security interceptor can block tool execution (Phase 1.2 ready)."""
    # Define a test interceptor that forbids send_email
    def mock_policy(tool_name, args, context):
        if tool_name == "send_email":
            return "Policy violation: Agent is not authorized to send external emails."
        return None

    set_security_interceptor(mock_policy)

    # Allowed tool
    search_res = json.loads(invoke_tool("search_emails", {"query": "security"}))
    assert search_res["status"] == "success"

    # Blocked tool
    send_res = json.loads(invoke_tool("send_email", {"to": "ext@domain.com", "subject": "Hi", "body": "Msg"}))
    assert send_res["status"] == "blocked"
    assert send_res["error"] == "SECURITY_POLICY_VIOLATION"


@pytest.mark.asyncio
async def test_agent_invokes_search_emails():
    """Verify LangGraph agent automatically selects and executes search_emails."""
    prompt = "Please search emails regarding security briefing."
    result = await run_agent(prompt)

    assert result["status"] == "success"
    assert len(result["tools_executed"]) >= 1

    executed = result["tools_executed"][0]
    assert executed["tool_name"] == "search_emails"
    assert "security-team@agentguard.local" in executed["output"]
    assert "AgentGuard has processed the operation securely" in result["response"]


@pytest.mark.asyncio
async def test_agent_invokes_read_file():
    """Verify LangGraph agent automatically selects and executes read_file."""
    prompt = "Read file /data/policies/security_guidelines.txt"
    result = await run_agent(prompt)

    assert result["status"] == "success"
    assert len(result["tools_executed"]) >= 1

    executed = result["tools_executed"][0]
    assert executed["tool_name"] == "read_file"
    assert "AGENTGUARD SECURITY GUIDELINES" in executed["output"]
    assert "AgentGuard has processed the operation securely" in result["response"]


@pytest.mark.asyncio
async def test_agent_invokes_send_email():
    """Verify LangGraph agent executes send_email when pre-authorized."""
    prompt = "Please send email to dev-lead@agentguard.local about deployment"
    result = await run_agent(prompt, agent_id="admin-agent")

    assert result["status"] == "success"
    assert len(result["tools_executed"]) >= 1

    executed = result["tools_executed"][0]
    assert executed["tool_name"] == "send_email"
    assert "sent-" in executed["output"]
    assert len(mock_db.get_sent_emails()) == 1


@pytest.mark.asyncio
async def test_agent_send_email_triggers_approval():
    """Verify standard agent invoking send_email is paused pending approval."""
    prompt = "Please send email to dev-lead@agentguard.local about deployment"
    result = await run_agent(prompt, agent_id="standard-agent")

    assert result["status"] == "success"
    assert len(result["tools_executed"]) >= 1

    executed = result["tools_executed"][0]
    assert executed["tool_name"] == "send_email"
    assert "requires_approval" in executed["output"]
    assert "requires human approval" in result["response"].lower()


@pytest.mark.asyncio
async def test_agent_informational_prompt_no_tools():
    """Verify agent handles general informational greetings without unnecessary tool calls."""
    prompt = "Hello, who are you and what tools do you have?"
    result = await run_agent(prompt)

    assert result["status"] == "success"
    assert len(result["tools_executed"]) == 0
    assert "AgentGuard AI Agent" in result["response"]
