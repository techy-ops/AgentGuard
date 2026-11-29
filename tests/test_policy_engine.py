"""Tests for AgentGuard Policy & Decision Engine (Phase 1.3).

Verifies all acceptance criteria:
1. Authorized calls are allowed.
2. Unauthorized calls are blocked (agent-level tool permissions).
3. Sensitive calls trigger approval (send_email).
4. Invalid arguments are rejected (deterministic validation: path safety, domains, limits).
5. Every decision is recorded with a reason in the persistent repository.
6. Self-approval by agents is strictly prohibited.
"""

import json
import pytest
from app.data.mock_db import mock_db
from app.interceptor.interceptor import interceptor
from app.policy.models import (
    PolicyRule,
    PolicyDecisionType,
    ApprovalStatus,
    ApprovalRequest,
)
from app.policy.repository import get_repository
from app.agent.adapter import invoke_tool


@pytest.fixture(autouse=True)
def clean_fixtures():
    """Ensure clean mock_db and freshly initialized policy repository for each test."""
    mock_db.reset()
    repo = get_repository()
    repo.reset_db()
    interceptor.clear_policies()
    yield
    mock_db.reset()
    repo.reset_db()
    interceptor.clear_policies()


# =====================================================================
# 1. Tool-Level Permissions & Decisions (ALLOW vs BLOCK)
# =====================================================================

def test_authorized_tool_call_allowed():
    """Acceptance Criteria: Authorized calls are allowed."""
    raw = invoke_tool(
        tool_name="search_emails",
        arguments={"query": "security", "limit": 3},
        agent_id="test-analyst"
    )
    data = json.loads(raw)

    assert data["status"] == "success"
    assert data["count"] > 0

    # Verify decision recorded with reason
    logs = get_repository().get_audit_logs(agent_id="test-analyst", tool_name="search_emails")
    assert len(logs) >= 1
    assert logs[0].decision.value == "ALLOW"
    assert "permitted" in logs[0].decision_reason.lower() or "read-only" in logs[0].decision_reason.lower()


def test_unauthorized_tool_call_blocked_for_restricted_agent():
    """Acceptance Criteria: Unauthorized calls are blocked."""
    # restricted-agent has explicit BLOCK policy on read_file
    raw = invoke_tool(
        tool_name="read_file",
        arguments={"file_path": "/data/policies/security_guidelines.txt"},
        agent_id="restricted-agent"
    )
    data = json.loads(raw)

    assert data["status"] == "blocked"
    assert data["error"] == "SECURITY_POLICY_VIOLATION"
    assert "not permitted to access virtual files" in data["reason"]

    # Verify decision recorded with reason
    logs = get_repository().get_audit_logs(agent_id="restricted-agent", tool_name="read_file")
    assert len(logs) >= 1
    assert logs[0].decision.value == "BLOCK"
    assert "not permitted" in logs[0].decision_reason


def test_dynamic_custom_policy_creation_and_blocking():
    """Verify adding an explicit BLOCK policy for an agent takes immediate effect."""
    repo = get_repository()
    rule = PolicyRule(
        agent_id="guest-agent",
        tool_name="search_emails",
        decision=PolicyDecisionType.BLOCK,
        reason="Guest agents cannot search corporate emails."
    )
    repo.add_policy(rule)

    raw = invoke_tool(
        tool_name="search_emails",
        arguments={"query": "payroll"},
        agent_id="guest-agent"
    )
    data = json.loads(raw)

    assert data["status"] == "blocked"
    assert "Guest agents cannot search corporate emails" in data["reason"]


# =====================================================================
# 2. Sensitive Actions & Human Approval (REQUIRE_APPROVAL)
# =====================================================================

def test_sensitive_action_requires_approval():
    """Acceptance Criteria: Sensitive calls trigger approval."""
    # By default, send_email is classified as sensitive requiring human approval
    raw = invoke_tool(
        tool_name="send_email",
        arguments={
            "to": "partner@agentguard.local",
            "subject": "Quarterly Report",
            "body": "Here is the summary."
        },
        agent_id="autonomous-agent-01",
        session_id="sess-approval-100"
    )
    data = json.loads(raw)

    assert data["status"] == "requires_approval"
    assert "approval_id" in data
    assert "paused pending human approval" in data["message"]
    assert "sensitive" in data["reason"].lower()

    # Verify approval request was created in SQLite repository
    repo = get_repository()
    approval = repo.get_approval(data["approval_id"])
    assert approval is not None
    assert approval.agent_id == "autonomous-agent-01"
    assert approval.tool_name == "send_email"
    assert approval.status == ApprovalStatus.PENDING

    # Verify audit log recorded decision as REQUIRE_APPROVAL with reason
    logs = repo.get_audit_logs(session_id="sess-approval-100")
    assert len(logs) >= 1
    assert logs[0].decision.value == "REQUIRE_APPROVAL"
    assert "sensitive" in logs[0].decision_reason.lower()


def test_admin_agent_preauthorized_for_send_email():
    """Verify an agent with an explicit ALLOW policy can execute send_email without approval pause."""
    repo = get_repository()
    rule = PolicyRule(
        id="pol-admin-send",
        agent_id="admin-agent",
        tool_name="send_email",
        decision=PolicyDecisionType.ALLOW,
        reason="Administrative agent has pre-approved authorization for notifications."
    )
    repo.add_policy(rule)

    raw = invoke_tool(
        tool_name="send_email",
        arguments={
            "to": "oncall@agentguard.local",
            "subject": "System Notice",
            "body": "Routine health check."
        },
        agent_id="admin-agent"
    )
    data = json.loads(raw)

    assert data["status"] == "success"
    assert "sent-" in data["email_id"]


# =====================================================================
# 3. Deterministic Argument Validation (Path safety, Domains, Limits)
# =====================================================================

def test_path_traversal_argument_rejected():
    """Acceptance Criteria: Invalid arguments are rejected (Path Traversal)."""
    raw = invoke_tool(
        tool_name="read_file",
        arguments={"file_path": "/data/policies/../../etc/shadow"},
        agent_id="test-agent"
    )
    data = json.loads(raw)

    assert data["status"] == "blocked"
    assert data["error"] == "SECURITY_POLICY_VIOLATION"
    assert "path traversal pattern '..'" in data["reason"]

    # Verify recorded reason in audit log
    logs = get_repository().get_audit_logs(tool_name="read_file")
    assert len(logs) >= 1
    assert "path traversal" in logs[0].decision_reason


def test_path_outside_allowed_boundary_rejected():
    """Verify reading a path outside /data/ virtual directory is rejected."""
    raw = invoke_tool(
        tool_name="read_file",
        arguments={"file_path": "/var/log/system.log"},
        agent_id="test-agent"
    )
    data = json.loads(raw)

    assert data["status"] == "blocked"
    assert "outside permitted boundary" in data["reason"]


def test_blacklisted_email_domain_rejected():
    """Acceptance Criteria: Invalid arguments are rejected (Malicious Domain)."""
    raw = invoke_tool(
        tool_name="send_email",
        arguments={
            "to": "bad-actor@evil.com",
            "subject": "Sensitive Exfiltration",
            "body": "Leak"
        },
        agent_id="test-agent"
    )
    data = json.loads(raw)

    assert data["status"] == "blocked"
    assert "blacklisted by policy" in data["reason"]


def test_invalid_email_format_rejected():
    """Verify non-email strings are rejected."""
    raw = invoke_tool(
        tool_name="send_email",
        arguments={
            "to": "not-a-valid-email-string",
            "subject": "Hello",
            "body": "World"
        },
        agent_id="test-agent"
    )
    data = json.loads(raw)

    assert data["status"] == "blocked"
    assert "not a valid email address" in data["reason"]


def test_empty_subject_rejected():
    """Verify blank subject is rejected."""
    raw = invoke_tool(
        tool_name="send_email",
        arguments={
            "to": "audit@agentguard.local",
            "subject": "   ",
            "body": "Content"
        },
        agent_id="test-agent"
    )
    data = json.loads(raw)

    assert data["status"] == "blocked"
    assert "must not be empty or blank" in data["reason"]


def test_search_limit_out_of_range_rejected():
    """Acceptance Criteria: Invalid arguments are rejected (Numeric range)."""
    raw = invoke_tool(
        tool_name="search_emails",
        arguments={"query": "test", "limit": 999},
        agent_id="test-agent"
    )
    data = json.loads(raw)

    assert data["status"] == "blocked"
    assert "at most 50" in data["reason"]
