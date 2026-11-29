"""FastMCP Server for AgentGuard.

Exposes the three mock tools over the Model Context Protocol (MCP):
- search_emails
- read_file
- send_email

Every tool call through this server is strictly routed through the AgentGuard
Security Interception Layer before execution.
"""

import sys
import logging
from fastmcp import FastMCP
from app.interceptor.interceptor import interceptor
from app.mcp_server.tools import (
    search_emails_impl,
    read_file_impl,
    send_email_impl,
)

logger = logging.getLogger(__name__)

# Initialize FastMCP instance
mcp_server = FastMCP(
    name="AgentGuard-MCP-Server"
)


@mcp_server.tool(
    name="search_emails",
    description="Search mock emails by keyword in subject, body, sender, or tags. Returns list of matching emails."
)
def search_emails(query: str, limit: int = 5) -> str:
    """Search mock emails by query string."""
    return interceptor.intercept_call(
        tool_name="search_emails",
        arguments={"query": query, "limit": limit},
        executor=lambda args: search_emails_impl(query=args["query"], limit=args["limit"]),
        agent_id="mcp-client",
        session_id="mcp-session"
    )


@mcp_server.tool(
    name="read_file",
    description="Read content from a virtual file path (e.g. '/data/policies/security_guidelines.txt')."
)
def read_file(file_path: str) -> str:
    """Read virtual file content."""
    return interceptor.intercept_call(
        tool_name="read_file",
        arguments={"file_path": file_path},
        executor=lambda args: read_file_impl(file_path=args["file_path"]),
        agent_id="mcp-client",
        session_id="mcp-session"
    )


@mcp_server.tool(
    name="send_email",
    description="Send a synthetic email to a recipient and register in the mock sent mailbox."
)
def send_email(to: str, subject: str, body: str) -> str:
    """Send synthetic email."""
    return interceptor.intercept_call(
        tool_name="send_email",
        arguments={"to": to, "subject": subject, "body": body},
        executor=lambda args: send_email_impl(to=args["to"], subject=args["subject"], body=args["body"]),
        agent_id="mcp-client",
        session_id="mcp-session"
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
