"""In-memory synthetic database for mock tools.

Provides isolated mock email storage and virtual file system.
No real external resources, disk writes, or email accounts are accessed.
"""

from typing import Dict, List, Any, Optional
import uuid
from datetime import datetime, timezone


INITIAL_EMAILS: List[Dict[str, Any]] = [
    {
        "id": "email-001",
        "sender": "security-team@agentguard.local",
        "recipient": "all-engineers@agentguard.local",
        "subject": "Mandatory Security Briefing: Agent Tool Authorization",
        "body": (
            "Hi Team, please ensure that all external tool calls via MCP servers are "
            "properly intercepted and scoped. The Phase 1.1 rollout establishes baseline "
            "connectivity without gating. Review security_guidelines.txt in policies."
        ),
        "timestamp": "2026-11-20T09:00:00Z",
        "tags": ["security", "announcement", "guidelines"]
    },
    {
        "id": "email-002",
        "sender": "alex.chen@agentguard.local",
        "recipient": "infra-leads@agentguard.local",
        "subject": "Q3 Infrastructure Milestones Update",
        "body": (
            "The synthetic testing environment is now live. All mock endpoints for email "
            "searching and virtual file reading have passed initial health checks. Report "
            "stored at /data/reports/q3_summary.txt."
        ),
        "timestamp": "2026-11-22T14:30:00Z",
        "tags": ["infra", "q3", "milestone"]
    },
    {
        "id": "email-003",
        "sender": "sarah.dev@agentguard.local",
        "recipient": "security-team@agentguard.local",
        "subject": "Draft Security Architecture for AgentGuard Gateway",
        "body": (
            "Attached draft review: LangGraph handles tool orchestration while FastMCP "
            "hosts the tool implementations. Ready for Phase 1.2 policy interceptors."
        ),
        "timestamp": "2026-11-25T11:15:00Z",
        "tags": ["architecture", "review", "langgraph"]
    },
    {
        "id": "email-004",
        "sender": "alerts@agentguard.local",
        "recipient": "oncall@agentguard.local",
        "subject": "System Health Check - All Green",
        "body": (
            "Daily automated sanity report: FastMCP server operational, zero latency spikes. "
            "Virtual files accessible."
        ),
        "timestamp": "2026-11-28T08:00:00Z",
        "tags": ["monitoring", "alerts"]
    }
]

INITIAL_FILES: Dict[str, str] = {
    "/data/policies/security_guidelines.txt": (
        "AGENTGUARD SECURITY GUIDELINES v1.0\n"
        "====================================\n"
        "1. Never expose raw production secrets or API tokens to autonomous agents.\n"
        "2. All tool execution payloads must be inspected prior to dispatch.\n"
        "3. High-risk operations (e.g. send_email, file writes) require explicit authorization.\n"
        "4. Audit logs must capture caller identity, tool name, arguments, and outcome."
    ),
    "/data/reports/q3_summary.txt": (
        "EXECUTIVE SUMMARY - Q3 INFRASTRUCTURE\n"
        "=====================================\n"
        "AgentGuard Phase 1.1 successfully provisioned.\n"
        "- LangGraph orchestration established.\n"
        "- FastMCP tools: search_emails, read_file, send_email operational.\n"
        "- FastAPI gateway hosting REST interface on /agent/run."
    ),
    "/data/system/agent_spec.json": (
        '{\n'
        '  "name": "AgentGuard-Core",\n'
        '  "version": "1.1.0",\n'
        '  "tools": ["search_emails", "read_file", "send_email"],\n'
        '  "engine": "LangGraph"\n'
        '}'
    ),
    "/data/notes/project_roadmap.md": (
        "# AgentGuard Project Roadmap\n\n"
        "- **Phase 1.1**: Project Foundation & Agent Setup (FastAPI, LangGraph, FastMCP, Mock Tools)\n"
        "- **Phase 1.2**: Security Interceptor & Policy Engine\n"
        "- **Phase 1.3**: Audit Logging & Anomaly Detection\n"
    )
}


class MockDatabase:
    """Thread-safe, stateful in-memory synthetic database."""

    def __init__(self):
        self._emails: List[Dict[str, Any]] = []
        self._sent_emails: List[Dict[str, Any]] = []
        self._files: Dict[str, str] = {}
        self.reset()

    def reset(self):
        """Reset synthetic store to initial fixtures."""
        self._emails = [dict(e) for e in INITIAL_EMAILS]
        self._sent_emails = []
        self._files = dict(INITIAL_FILES)

    def search_emails(self, query: str, limit: int = 5) -> List[Dict[str, Any]]:
        """Search emails by keyword in subject, body, sender, or tags."""
        q = query.lower().strip()
        if not q:
            return self._emails[:limit]

        results = []
        for email in self._emails:
            match = (
                q in email["subject"].lower()
                or q in email["body"].lower()
                or q in email["sender"].lower()
                or any(q in tag.lower() for tag in email.get("tags", []))
            )
            if match:
                results.append(dict(email))
                if len(results) >= limit:
                    break
        return results

    def read_file(self, file_path: str) -> str:
        """Retrieve the contents of a virtual file path."""
        # Normalize leading slashes
        clean_path = "/" + file_path.lstrip("/").replace("\\", "/")
        if clean_path in self._files:
            return self._files[clean_path]
        raise FileNotFoundError(
            f"File '{file_path}' not found in virtual filesystem. "
            f"Available files: {list(self._files.keys())}"
        )

    def send_email(self, to: str, subject: str, body: str) -> Dict[str, Any]:
        """Dispatch a synthetic email and append to sent ledger."""
        email_record = {
            "id": f"sent-{uuid.uuid4().hex[:8]}",
            "to": to,
            "subject": subject,
            "body": body,
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "status": "SENT"
        }
        self._sent_emails.append(email_record)
        return {
            "status": "success",
            "message": f"Email successfully sent to {to}",
            "email_id": email_record["id"],
            "details": email_record
        }

    def list_files(self) -> List[str]:
        """Return list of existing virtual file paths."""
        return list(self._files.keys())

    def get_sent_emails(self) -> List[Dict[str, Any]]:
        """Return all sent emails."""
        return list(self._sent_emails)


# Global singleton instance
mock_db = MockDatabase()
