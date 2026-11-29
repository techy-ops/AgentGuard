"""Synthetic mock tool implementations for AgentGuard.

All tools interact strictly with the in-memory mock_db fixtures.
No real network, disk, or external services are accessed.
"""

import json
import logging
from typing import Optional
from app.data.mock_db import mock_db

logger = logging.getLogger(__name__)


def search_emails_impl(query: str, limit: int = 5) -> str:
    """Search mock emails matching the query keyword in subject, body, sender, or tags.

    Args:
        query: The search term or topic to search for (e.g. 'security', 'Q3', 'milestone').
        limit: Maximum number of results to return (default 5).

    Returns:
        JSON string containing the list of matching email objects.
    """
    logger.info("Executing mock tool: search_emails(query='%s', limit=%d)", query, limit)
    try:
        results = mock_db.search_emails(query=query, limit=limit)
        return json.dumps({
            "status": "success",
            "query": query,
            "count": len(results),
            "results": results
        }, indent=2)
    except Exception as exc:
        logger.error("Error in search_emails: %s", exc)
        return json.dumps({"status": "error", "message": str(exc)})


def read_file_impl(file_path: str) -> str:
    """Read the contents of a virtual file path in the synthetic filesystem.

    Args:
        file_path: Virtual file path (e.g. '/data/policies/security_guidelines.txt').

    Returns:
        The text content of the requested file or an error message.
    """
    logger.info("Executing mock tool: read_file(file_path='%s')", file_path)
    try:
        content = mock_db.read_file(file_path)
        return json.dumps({
            "status": "success",
            "file_path": file_path,
            "content": content
        }, indent=2)
    except FileNotFoundError as fnf:
        logger.warning("File not found in virtual filesystem: %s", file_path)
        return json.dumps({
            "status": "error",
            "message": str(fnf),
            "available_files": mock_db.list_files()
        }, indent=2)
    except Exception as exc:
        logger.error("Error in read_file: %s", exc)
        return json.dumps({"status": "error", "message": str(exc)})


def send_email_impl(to: str, subject: str, body: str) -> str:
    """Send a mock email to a specified recipient and store in the sent ledger.

    Args:
        to: Recipient email address (e.g. 'security-team@agentguard.local').
        subject: Email subject line.
        body: Body text of the email message.

    Returns:
        JSON string confirming receipt and generated email ID.
    """
    logger.info("Executing mock tool: send_email(to='%s', subject='%s')", to, subject)
    try:
        if not to or not to.strip():
            return json.dumps({"status": "error", "message": "Recipient 'to' cannot be empty."})
        if not subject or not subject.strip():
            return json.dumps({"status": "error", "message": "Subject cannot be empty."})
        
        result = mock_db.send_email(to=to.strip(), subject=subject.strip(), body=body)
        return json.dumps(result, indent=2)
    except Exception as exc:
        logger.error("Error in send_email: %s", exc)
        return json.dumps({"status": "error", "message": str(exc)})
