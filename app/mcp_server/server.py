"""FastMCP Server for AgentGuard.

Exposes the three mock tools over the Model Context Protocol (MCP):
- search_emails
- read_file
- send_email
"""

import sys
import logging
from fastmcp import FastMCP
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
    return search_emails_impl(query=query, limit=limit)


@mcp_server.tool(
    name="read_file",
    description="Read content from a virtual file path (e.g. '/data/policies/security_guidelines.txt')."
)
def read_file(file_path: str) -> str:
    """Read virtual file content."""
    return read_file_impl(file_path=file_path)


@mcp_server.tool(
    name="send_email",
    description="Send a synthetic email to a recipient and register in the mock sent mailbox."
)
def send_email(to: str, subject: str, body: str) -> str:
    """Send synthetic email."""
    return send_email_impl(to=to, subject=subject, body=body)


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
