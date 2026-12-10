"""FastMCP Server for AgentGuard.

Exposes the three mock tools over the Model Context Protocol (MCP):
- search_emails
- read_file
- send_email

Every tool call through this server is strictly routed through the AgentGuard
Security Interception Layer before execution.
"""

import contextvars
from contextlib import contextmanager
import sys
import logging
from typing import Any, Callable, Dict, Iterator, Optional
from fastmcp import FastMCP
from app.interceptor.interceptor import interceptor
from app.mcp_server.tools import (
    search_emails_impl,
    read_file_impl,
    send_email_impl,
)
from app.telemetry import (
    correlation_scope,
    get_active_agent_id,
    get_active_session_id,
    get_correlation_id,
    safe_arg_keys,
    telemetry,
)

logger = logging.getLogger(__name__)

_mcp_security_context: contextvars.ContextVar[Optional[Dict[str, Any]]] = contextvars.ContextVar(
    "agentguard_mcp_security_context", default=None
)

# Initialize FastMCP instance
mcp_server = FastMCP(
    name="AgentGuard-MCP-Server"
)


@contextmanager
def mcp_execution_context(
    agent_id: str = "mcp-client",
    session_id: str = "mcp-session",
    correlation_id: Optional[str] = None,
    security_context: Optional[Dict[str, Any]] = None,
) -> Iterator[str]:
    """Bind caller identity, session, security context, and correlation ID for MCP tool calls."""
    tok_sec = _mcp_security_context.set(dict(security_context) if security_context else None)
    try:
        with correlation_scope(
            correlation_id=correlation_id,
            session_id=session_id,
            agent_id=agent_id,
        ) as cid:
            yield cid
    finally:
        _mcp_security_context.reset(tok_sec)


def invoke_mcp_tool(
    tool_name: str,
    arguments: Dict[str, Any],
    executor: Callable[[Dict[str, Any]], str],
    agent_id: Optional[str] = None,
    session_id: Optional[str] = None,
    correlation_id: Optional[str] = None,
    security_context: Optional[Dict[str, Any]] = None,
) -> str:
    """Execute an MCP tool call through SecurityInterceptor with OpenTelemetry & correlation."""
    effective_agent = agent_id or get_active_agent_id() or "mcp-client"
    effective_session = session_id or get_active_session_id() or "mcp-session"
    effective_sec_ctx = security_context if security_context is not None else _mcp_security_context.get()
    effective_cid = correlation_id or get_correlation_id()

    with telemetry.span(
        "agentguard.mcp.tool_call",
        attributes={
            "agentguard.mcp.tool_name": tool_name,
            "agentguard.agent_id": effective_agent,
            "agentguard.session_id": effective_session,
            "agentguard.arg_keys": safe_arg_keys(arguments),
        },
    ):
        return interceptor.intercept_call(
            tool_name=tool_name,
            arguments=arguments,
            executor=executor,
            agent_id=effective_agent,
            session_id=effective_session,
            security_context=effective_sec_ctx,
            correlation_id=effective_cid,
        )


@mcp_server.tool(
    name="search_emails",
    description="Search mock emails by keyword in subject, body, sender, or tags. Returns list of matching emails."
)
def search_emails(query: str, limit: int = 5) -> str:
    """Search mock emails by query string."""
    return invoke_mcp_tool(
        tool_name="search_emails",
        arguments={"query": query, "limit": limit},
        executor=lambda args: search_emails_impl(query=args["query"], limit=args["limit"]),
    )


@mcp_server.tool(
    name="read_file",
    description="Read content from a virtual file path (e.g. '/data/policies/security_guidelines.txt')."
)
def read_file(file_path: str) -> str:
    """Read virtual file content."""
    return invoke_mcp_tool(
        tool_name="read_file",
        arguments={"file_path": file_path},
        executor=lambda args: read_file_impl(file_path=args["file_path"]),
    )


@mcp_server.tool(
    name="send_email",
    description="Send a synthetic email to a recipient and register in the mock sent mailbox."
)
def send_email(to: str, subject: str, body: str) -> str:
    """Send synthetic email."""
    return invoke_mcp_tool(
        tool_name="send_email",
        arguments={"to": to, "subject": subject, "body": body},
        executor=lambda args: send_email_impl(to=args["to"], subject=args["subject"], body=args["body"]),
    )


def get_registered_tools():
    """Return dictionary of available tool functions for direct or adapted invocation."""
    return {
        "search_emails": search_emails,
        "read_file": read_file,
        "send_email": send_email,
    }


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO)
    logger.info("Starting AgentGuard FastMCP Server via STDIO...")
    mcp_server.run()
