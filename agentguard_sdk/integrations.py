"""Developer integration helpers for embedded LangGraph, MCP, and custom tools.

Reuses AgentGuard's existing SecurityInterceptor, GuardedToolAdapter, and FastMCP
context bindings so framework integrations remain thin and never duplicate security logic.
"""

from typing import Any, Callable, Dict, List, Optional
from langchain_core.tools import StructuredTool

from app.agent.adapter import GuardedToolAdapter, get_langchain_tools, invoke_tool
from app.agent.graph import run_agent
from app.interceptor.interceptor import interceptor
from app.mcp_server.server import invoke_mcp_tool, mcp_execution_context


def create_langgraph_tools(
    *,
    agent_id: str = "agentguard-agent",
    session_id: Optional[str] = None,
    security_context: Optional[Dict[str, Any]] = None,
    correlation_id: Optional[str] = None,
) -> List[StructuredTool]:
    """Return AgentGuard-protected LangChain/LangGraph tools bound to caller context."""
    return get_langchain_tools(
        agent_id=agent_id,
        session_id=session_id,
        security_context=security_context,
        correlation_id=correlation_id,
    )


def create_tool_adapter(
    *,
    agent_id: str = "agentguard-agent",
    session_id: Optional[str] = None,
    security_context: Optional[Dict[str, Any]] = None,
    correlation_id: Optional[str] = None,
) -> GuardedToolAdapter:
    """Create a context-bound GuardedToolAdapter reusing the core SecurityInterceptor."""
    return GuardedToolAdapter(
        agent_id=agent_id,
        session_id=session_id,
        security_context=security_context,
        correlation_id=correlation_id,
    )


def guard_custom_tool(
    tool_name: str,
    arguments: Dict[str, Any],
    executor: Callable[[Dict[str, Any]], str],
    *,
    agent_id: str = "agentguard-agent",
    session_id: Optional[str] = None,
    security_context: Optional[Dict[str, Any]] = None,
    correlation_id: Optional[str] = None,
) -> str:
    """Execute any custom Python tool callable strictly through SecurityInterceptor."""
    return interceptor.intercept_call(
        tool_name=tool_name,
        arguments=arguments,
        executor=executor,
        agent_id=agent_id,
        session_id=session_id,
        security_context=security_context,
        correlation_id=correlation_id,
    )


__all__ = [
    "GuardedToolAdapter",
    "create_langgraph_tools",
    "create_tool_adapter",
    "guard_custom_tool",
    "invoke_mcp_tool",
    "invoke_tool",
    "mcp_execution_context",
    "run_agent",
]
