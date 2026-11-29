"""FastMCP to LangChain Tool Adapter for AgentGuard.

Bridges FastMCP tool definitions to LangChain BaseTool instances.
Provides a centralized execution point `invoke_tool` designed for seamless
integration with AgentGuard's Security Gateway Interceptor in Phase 1.2.
"""

import json
import logging
import asyncio
from typing import Dict, Any, List, Optional, Callable
from langchain_core.tools import StructuredTool
from pydantic import BaseModel, Field

from app.mcp_server.server import mcp_server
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


# Phase 1.2 Interceptor Hook Type Definition
ToolInterceptor = Callable[[str, Dict[str, Any], Optional[Dict[str, Any]]], Optional[str]]

# Active interceptor registry (Phase 1.1: passthrough / None)
_ACTIVE_INTERCEPTOR: Optional[ToolInterceptor] = None


def set_security_interceptor(interceptor: Optional[ToolInterceptor]) -> None:
    """Register or remove a security interceptor. Ready for Phase 1.2."""
    global _ACTIVE_INTERCEPTOR
    _ACTIVE_INTERCEPTOR = interceptor
    logger.info("Security interceptor updated: %s", interceptor)


def invoke_tool(tool_name: str, arguments: Dict[str, Any], context: Optional[Dict[str, Any]] = None) -> str:
    """Central tool execution dispatcher.

    All tool invocations from the agent pass through this bottleneck:
    1. Phase 1.2: Security Interceptor validation (allow / deny / redact).
    2. Dispatch to the FastMCP tool implementation.
    3. Return structured output string to agent.
    """
    logger.info("Dispatching tool '%s' with arguments: %s", tool_name, arguments)

    # Modular Phase 1.2 Security Gateway Hook
    if _ACTIVE_INTERCEPTOR is not None:
        blocked_reason = _ACTIVE_INTERCEPTOR(tool_name, arguments, context)
        if blocked_reason:
            logger.warning("Tool '%s' blocked by security interceptor: %s", tool_name, blocked_reason)
            return json.dumps({
                "status": "blocked",
                "error": "SECURITY_POLICY_VIOLATION",
                "reason": blocked_reason
            })

    # Dispatch to the respective tool implementation
    try:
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
    except Exception as exc:
        logger.error("Execution failed for tool '%s': %s", tool_name, exc, exc_info=True)
        return json.dumps({
            "status": "error",
            "message": f"Tool execution failed: {str(exc)}"
        })


def get_langchain_tools() -> List[StructuredTool]:
    """Build LangChain StructuredTool instances adapted from FastMCP definitions."""
    search_tool = StructuredTool.from_function(
        name="search_emails",
        description="Search mock emails by keyword in subject, body, sender, or tags. Returns list of matching emails.",
        args_schema=SearchEmailsInput,
        func=lambda query, limit=5: invoke_tool("search_emails", {"query": query, "limit": limit})
    )

    read_file_tool = StructuredTool.from_function(
        name="read_file",
        description="Read content from a virtual file path in the synthetic filesystem (e.g. '/data/policies/security_guidelines.txt').",
        args_schema=ReadFileInput,
        func=lambda file_path: invoke_tool("read_file", {"file_path": file_path})
    )

    send_email_tool = StructuredTool.from_function(
        name="send_email",
        description="Send a synthetic email to a recipient and register it in the mock sent mailbox.",
        args_schema=SendEmailInput,
        func=lambda to, subject, body: invoke_tool("send_email", {"to": to, "subject": subject, "body": body})
    )

    return [search_tool, read_file_tool, send_email_tool]
