"""FastMCP to LangChain Tool Adapter for AgentGuard.

Bridges FastMCP tool definitions to LangChain BaseTool instances.
Provides a centralized execution point `invoke_tool` strictly routed through
the AgentGuard Security Interception Layer.
"""

import json
import logging
from typing import Dict, Any, List, Optional, Callable
from langchain_core.tools import StructuredTool
from pydantic import BaseModel, Field

from app.interceptor.interceptor import interceptor
from app.interceptor.models import ToolCallContext, InterceptionDecision, InterceptionStatus
from app.interceptor.policy import BasePolicy
from app.mcp_server.tools import search_emails_impl, read_file_impl, send_email_impl

logger = logging.getLogger(__name__)


# Pydantic argument schemas for clear LLM tool calling definitions
class SearchEmailsInput(BaseModel):
    query: str = Field(description="Search term or keywords to filter emails by subject, body, sender, or tags.")
    limit: int = Field(default=5, description="Maximum number of search results to return.")


class ReadFileInput(BaseModel):
    file_path: str = Field(description="Path of the virtual file to read, e.g. '/data/policies/security_guidelines.txt'.")


class SendEmailInput(BaseModel):
    to: str = Field(description="Destination recipient email address, e.g. 'security-team@agentguard.local'.")
    subject: str = Field(description="Subject line of the email.")
    body: str = Field(description="Body message content of the email.")


# Phase 1.1 Compatibility: Interceptor Hook Type Definition
ToolInterceptor = Callable[[str, Dict[str, Any], Optional[Dict[str, Any]]], Optional[str]]


class _LegacyInterceptorBridgePolicy(BasePolicy):
    """Bridges Phase 1.1 callable interceptors into the Phase 1.2 policy engine."""

    def __init__(self, callback: ToolInterceptor):
        self._callback = callback

    def evaluate(self, context: ToolCallContext) -> InterceptionDecision:
        blocked_reason = self._callback(
            context.tool_name,
            context.arguments,
            context.security_context
        )
        if blocked_reason:
            return InterceptionDecision(
                status=InterceptionStatus.BLOCK,
                reason=blocked_reason
            )
        return InterceptionDecision(status=InterceptionStatus.ALLOW)


def set_security_interceptor(interceptor_fn: Optional[ToolInterceptor]) -> None:
    """Register or remove a custom security interceptor / policy.

    Preserves full Phase 1.1 compatibility while routing through Phase 1.2 architecture.
    """
    interceptor.remove_policy(_LegacyInterceptorBridgePolicy)
    if interceptor_fn is not None:
        policy = _LegacyInterceptorBridgePolicy(interceptor_fn)
        interceptor.register_policy(policy)
        logger.info("Registered legacy interceptor bridge policy")


def _execute_tool_implementation(tool_name: str, arguments: Dict[str, Any]) -> str:
    """Internal dispatcher for tool implementations."""
    if tool_name == "search_emails":
        query = arguments.get("query", "")
        limit = int(arguments.get("limit", 5))
        return search_emails_impl(query=query, limit=limit)

    elif tool_name == "read_file":
        file_path = arguments.get("file_path", "")
        return read_file_impl(file_path=file_path)

    elif tool_name == "send_email":
        to = arguments.get("to", "")
        subject = arguments.get("subject", "")
        body = arguments.get("body", "")
        return send_email_impl(to=to, subject=subject, body=body)

    else:
        return json.dumps({
            "status": "error",
            "message": f"Unknown tool: '{tool_name}'"
        })


def invoke_tool(
    tool_name: str,
    arguments: Dict[str, Any],
    context: Optional[Dict[str, Any]] = None,
    agent_id: str = "agentguard-agent",
    session_id: Optional[str] = None,
    call_id: Optional[str] = None,
    correlation_id: Optional[str] = None,
) -> str:
    """Central tool execution gateway.

    All tool invocations pass through the SecurityInterceptor.
    Captures: agent ID, session ID, tool name, arguments, timestamp, call ID, and correlation ID.
    Logs request and result, and prevents direct execution bypass.
    """
    return interceptor.intercept_call(
        tool_name=tool_name,
        arguments=arguments,
        executor=lambda args: _execute_tool_implementation(tool_name, args),
        agent_id=agent_id,
        session_id=session_id,
        security_context=context,
        call_id=call_id,
        correlation_id=correlation_id,
    )


class GuardedToolAdapter:
    """Context-bound adapter exposing AgentGuard-protected tools for LangChain/LangGraph."""

    def __init__(
        self,
        agent_id: str = "agentguard-agent",
        session_id: Optional[str] = None,
        security_context: Optional[Dict[str, Any]] = None,
        correlation_id: Optional[str] = None,
    ) -> None:
        self.agent_id = agent_id
        self.session_id = session_id
        self.security_context = dict(security_context) if security_context else None
        self.correlation_id = correlation_id

    def invoke(
        self,
        tool_name: str,
        arguments: Dict[str, Any],
        call_id: Optional[str] = None,
    ) -> str:
        """Invoke a named tool strictly through the SecurityInterceptor with bound context."""
        return invoke_tool(
            tool_name=tool_name,
            arguments=arguments,
            context=self.security_context,
            agent_id=self.agent_id,
            session_id=self.session_id,
            call_id=call_id,
            correlation_id=self.correlation_id,
        )

    def langchain_tools(self) -> List[StructuredTool]:
        """Return LangChain StructuredTool instances bound to this adapter's context."""
        return get_langchain_tools(
            agent_id=self.agent_id,
            session_id=self.session_id,
            security_context=self.security_context,
            correlation_id=self.correlation_id,
        )


def get_langchain_tools(
    agent_id: str = "agentguard-agent",
    session_id: Optional[str] = None,
    security_context: Optional[Dict[str, Any]] = None,
    correlation_id: Optional[str] = None,
) -> List[StructuredTool]:
    """Build LangChain StructuredTool instances adapted from FastMCP definitions."""
    search_tool = StructuredTool.from_function(
        name="search_emails",
        description="Search mock emails by keyword in subject, body, sender, or tags. Returns list of matching emails.",
        args_schema=SearchEmailsInput,
        func=lambda query, limit=5: invoke_tool(
            "search_emails",
            {"query": query, "limit": limit},
            context=security_context,
            agent_id=agent_id,
            session_id=session_id,
            correlation_id=correlation_id,
        ),
    )

    read_file_tool = StructuredTool.from_function(
        name="read_file",
        description="Read content from a virtual file path in the synthetic filesystem (e.g. '/data/policies/security_guidelines.txt').",
        args_schema=ReadFileInput,
        func=lambda file_path: invoke_tool(
            "read_file",
            {"file_path": file_path},
            context=security_context,
            agent_id=agent_id,
            session_id=session_id,
            correlation_id=correlation_id,
        ),
    )

    send_email_tool = StructuredTool.from_function(
        name="send_email",
        description="Send a synthetic email to a recipient and register it in the mock sent mailbox.",
        args_schema=SendEmailInput,
        func=lambda to, subject, body: invoke_tool(
            "send_email",
            {"to": to, "subject": subject, "body": body},
            context=security_context,
            agent_id=agent_id,
            session_id=session_id,
            correlation_id=correlation_id,
        ),
    )

    return [search_tool, read_file_tool, send_email_tool]
