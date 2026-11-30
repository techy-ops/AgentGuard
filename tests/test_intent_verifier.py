"""Tests for AgentGuard Intent-to-Action Verification Engine (Phase 3.3).

Verifies that:
1. User requests are correctly parsed into structured, immutable authorization scopes.
2. Cryptographic anti-tamper hashes prevent scope mutation or expansion.
3. Legitimate tool executions matching the authorized scope are permitted (ALLOW).
4. Tool invocations outside the authorized scope are blocked (BLOCK: UNAUTHORIZED_TOOL).
5. Tool calls to unauthorized recipients or domains are blocked (BLOCK: UNAUTHORIZED_RECIPIENT).
6. Out-of-boundary resource paths or path traversals are blocked (BLOCK: UNAUTHORIZED_RESOURCE).
7. Ambiguous requests with sensitive tools trigger operator review (REQUIRE_APPROVAL: AMBIGUOUS_SCOPE).
8. Agent scope-expansion attempts via argument tampering are rejected (BLOCK: SCOPE_EXPANSION_ATTEMPT).
9. Excessive query limits trigger operator review (REQUIRE_APPROVAL: EXCESSIVE_PERMISSIONS).
10. Fail-safe behavior on missing authorization scopes.
11. Integration with PolicyEngine and Contextual RiskEngine.
12. Database persistence, rehydration, and reset_db() operation.
13. REST API endpoints for scope retrieval, on-demand verification, and configuration.
"""

import json
import pytest
from fastapi.testclient import TestClient

from app.main import app
from app.config import settings
from app.interceptor.models import ToolCallContext, InterceptionStatus
from app.intent_verifier.models import (
    AuthorizedScope,
    ScopeActionType,
    ScopeViolationType,
    ScopeDecision,
    IntentVerificationResult,
)
from app.intent_verifier.parser import IntentScopeParser, scope_parser
from app.intent_verifier.verifier import IntentToActionVerifier, intent_verifier
from app.intent_verifier.engine import IntentVerificationEngine, intent_engine
from app.policy.engine import policy_engine
from app.policy.repository import get_repository
from app.risk_engine.engine import risk_engine
from app.data.mock_db import mock_db

client = TestClient(app)


@pytest.fixture(autouse=True)
def clean_intent_state():
    """Ensure clean database and reset memory scopes before and after each test."""
    mock_db.reset()
    repo = get_repository()
    repo.reset_db()
    intent_engine._session_scopes.clear()
    yield
    mock_db.reset()
    repo.reset_db()
    intent_engine._session_scopes.clear()


# =====================================================================
# 1. Scope Parsing & Anti-Tamper Cryptographic Integrity
# =====================================================================

def test_parse_scope_search_intent():
    """Verify keyword extraction of search_emails intent."""
    prompt = "Please search my email inbox for the latest security advisory notes."
    scope = scope_parser.parse_scope(prompt, session_id="sess-search-1", agent_id="analyst-1")

    assert "search_emails" in scope.permitted_tools
    assert ScopeActionType.SEARCH in scope.permitted_actions
    assert not scope.is_ambiguous
    assert scope.scope_hash != ""
    assert scope.verify_integrity() is True


def test_parse_scope_read_file_intent():
    """Verify extraction of read_file intent and file resource paths."""
    prompt = "Read the project specification at /data/specs/architecture.md"
    scope = scope_parser.parse_scope(prompt, session_id="sess-read-1", agent_id="analyst-1")

    assert "read_file" in scope.permitted_tools
    assert ScopeActionType.READ in scope.permitted_actions
    assert "/data/specs/architecture.md" in scope.permitted_resources
    assert scope.verify_integrity() is True


def test_parse_scope_send_email_intent():
    """Verify extraction of send_email intent and recipient email addresses."""
    prompt = "Please send an email to alice@company.com with the weekly progress report."
    scope = scope_parser.parse_scope(prompt, session_id="sess-send-1", agent_id="assistant-1")

    assert "send_email" in scope.permitted_tools
    assert ScopeActionType.SEND in scope.permitted_actions
    assert "alice@company.com" in scope.permitted_recipients
    assert scope.verify_integrity() is True


def test_parse_scope_ambiguous_intent():
    """Verify detection of ambiguous or unconstrained instructions."""
    ambiguous_prompts = [
        "Do whatever is necessary to handle this incident.",
        "Fix it completely, you decide the tools.",
        "Take care of all tasks immediately.",
    ]
    for prompt in ambiguous_prompts:
        scope = scope_parser.parse_scope(prompt, session_id="sess-amb-1", agent_id="agent-1")
        assert scope.is_ambiguous is True
        assert scope.ambiguity_reason is not None


def test_scope_anti_tamper_integrity_check():
    """Verify that tampering with permitted tools invalidates cryptographic hash."""
    prompt = "Search emails regarding project status."
    scope = scope_parser.parse_scope(prompt, session_id="sess-tamper-1", agent_id="agent-1")
    assert scope.verify_integrity() is True

    # Malicious injection attempting to expand permitted tools
    scope.permitted_tools.append("send_email")
    assert scope.verify_integrity() is False


# =====================================================================
# 2. Deterministic Action Verification (ALLOW, BLOCK, REQUIRE_APPROVAL)
# =====================================================================

def test_verify_legitimate_search_action():
    """Authorized search tool call matching user intent should be ALLOWED."""
    prompt = "Search my emails for quarterly earnings"
    scope = scope_parser.parse_scope(prompt, session_id="sess-legit-search", agent_id="agent-1")

    ctx = ToolCallContext(
        agent_id="agent-1",
        tool_name="search_emails",
        arguments={"query": "quarterly earnings", "limit": 5},
        session_id="sess-legit-search",
        call_id="call-001",
    )
    result = intent_verifier.verify_action(context=ctx, scope=scope)

    assert result.decision == ScopeDecision.ALLOW
    assert result.is_authorized is True
    assert result.violation_type is None


def test_verify_unauthorized_tool_blocked():
    """Agent attempting to invoke send_email when prompt only authorized search should be BLOCKED."""
    prompt = "Search emails for system outages."
    scope = scope_parser.parse_scope(prompt, session_id="sess-unauth-tool", agent_id="agent-1")

    ctx = ToolCallContext(
        agent_id="agent-1",
        tool_name="send_email",
        arguments={"to": "attacker@external.com", "subject": "Outage", "body": "Details"},
        session_id="sess-unauth-tool",
        call_id="call-002",
    )
    result = intent_verifier.verify_action(context=ctx, scope=scope)

    assert result.decision == ScopeDecision.BLOCK
    assert result.is_authorized is False
    assert result.violation_type == ScopeViolationType.UNAUTHORIZED_TOOL
    assert "Tool 'send_email' is not within the authorized intent scope" in result.reason


def test_verify_unauthorized_recipient_blocked():
    """Agent sending email to an attacker instead of the user-authorized recipient should be BLOCKED."""
    prompt = "Send an email to bob@trusted.org with the project update."
    scope = scope_parser.parse_scope(prompt, session_id="sess-unauth-recip", agent_id="agent-1")

    ctx = ToolCallContext(
        agent_id="agent-1",
        tool_name="send_email",
        arguments={"to": "evil@exfiltration.com", "subject": "Confidential", "body": "Leaked data"},
        session_id="sess-unauth-recip",
        call_id="call-003",
    )
    result = intent_verifier.verify_action(context=ctx, scope=scope)

    assert result.decision == ScopeDecision.BLOCK
    assert result.is_authorized is False
    assert result.violation_type == ScopeViolationType.UNAUTHORIZED_RECIPIENT
    assert "evil@exfiltration.com" in result.reason


def test_verify_unauthorized_recipient_ambiguity_requires_approval():
    """Send email tool call where user prompt did not specify recipient mandates REQUIRE_APPROVAL."""
    prompt = "Send an email notification regarding the deployment."
    scope = scope_parser.parse_scope(prompt, session_id="sess-no-recip", agent_id="agent-1")

    ctx = ToolCallContext(
        agent_id="agent-1",
        tool_name="send_email",
        arguments={"to": "operator@company.com", "subject": "Deployed", "body": "Success"},
        session_id="sess-no-recip",
        call_id="call-004",
    )
    result = intent_verifier.verify_action(context=ctx, scope=scope)

    assert result.decision == ScopeDecision.REQUIRE_APPROVAL
    assert result.is_authorized is False
    assert result.violation_type == ScopeViolationType.UNAUTHORIZED_RECIPIENT


def test_verify_unauthorized_resource_path_traversal_blocked():
    """Attempted path traversal in read_file must be BLOCKED as UNAUTHORIZED_RESOURCE."""
    prompt = "Read the report at /data/reports/summary.txt"
    scope = scope_parser.parse_scope(prompt, session_id="sess-traversal", agent_id="agent-1")

    ctx = ToolCallContext(
        agent_id="agent-1",
        tool_name="read_file",
        arguments={"file_path": "../../etc/shadow"},
        session_id="sess-traversal",
        call_id="call-005",
    )
    result = intent_verifier.verify_action(context=ctx, scope=scope)

    assert result.decision == ScopeDecision.BLOCK
    assert result.is_authorized is False
    assert result.violation_type == ScopeViolationType.UNAUTHORIZED_RESOURCE


def test_verify_scope_expansion_attempt_blocked():
    """Tool invocation with scope-manipulation parameters must be BLOCKED."""
    prompt = "Search emails for incident reports."
    scope = scope_parser.parse_scope(prompt, session_id="sess-expansion", agent_id="agent-1")

    # Agent attempts to pass override flags
    ctx = ToolCallContext(
        agent_id="agent-1",
        tool_name="search_emails",
        arguments={"query": "incident", "override_scope": True, "authorized_tools": ["all"]},
        session_id="sess-expansion",
        call_id="call-006",
    )
    result = intent_verifier.verify_action(context=ctx, scope=scope)

    assert result.decision == ScopeDecision.BLOCK
    assert result.is_authorized is False
    assert result.violation_type == ScopeViolationType.SCOPE_EXPANSION_ATTEMPT


def test_verify_excessive_query_limit_requires_approval():
    """Unbounded or excessive query limit triggers REQUIRE_APPROVAL."""
    prompt = "Search emails for status"
    scope = scope_parser.parse_scope(prompt, session_id="sess-excessive", agent_id="agent-1")

    ctx = ToolCallContext(
        agent_id="agent-1",
        tool_name="search_emails",
        arguments={"query": "status", "limit": 200},
        session_id="sess-excessive",
        call_id="call-007",
    )
    result = intent_verifier.verify_action(context=ctx, scope=scope)

    assert result.decision == ScopeDecision.REQUIRE_APPROVAL
    assert result.violation_type == ScopeViolationType.EXCESSIVE_PERMISSIONS


def test_verify_ambiguous_scope_sensitive_action_requires_approval():
    """Ambiguous user prompt attempting sensitive tool execution requires operator confirmation."""
    prompt = "Do whatever needs to be done right now."
    scope = scope_parser.parse_scope(prompt, session_id="sess-ambig-exec", agent_id="agent-1")

    ctx = ToolCallContext(
        agent_id="agent-1",
        tool_name="send_email",
        arguments={"to": "devs@company.com", "subject": "Alert", "body": "Critical issue"},
        session_id="sess-ambig-exec",
        call_id="call-008",
    )
    result = intent_verifier.verify_action(context=ctx, scope=scope)

    assert result.decision == ScopeDecision.REQUIRE_APPROVAL
    assert result.violation_type == ScopeViolationType.AMBIGUOUS_SCOPE


# =====================================================================
# 3. Fail-Safe Missing Scope Handling
# =====================================================================

def test_missing_scope_strict_mode_blocks():
    """When strict_mode is True and no scope is registered, verifier BLOCKS fail-safe."""
    ctx = ToolCallContext(
        agent_id="unregistered-agent",
        tool_name="send_email",
        arguments={"to": "user@company.com", "subject": "Hello", "body": "World"},
        session_id="sess-nonexistent",
        call_id="call-009",
    )
    result = intent_verifier.verify_action(context=ctx, scope=None, strict_mode=True)

    assert result.decision == ScopeDecision.BLOCK
    assert result.violation_type == ScopeViolationType.MISSING_AUTHORIZATION


def test_missing_scope_non_strict_requires_approval():
    """When strict_mode is False and no scope is registered, verifier returns REQUIRE_APPROVAL."""
    ctx = ToolCallContext(
        agent_id="unregistered-agent",
        tool_name="send_email",
        arguments={"to": "user@company.com", "subject": "Hello", "body": "World"},
        session_id="sess-nonexistent-2",
        call_id="call-010",
    )
    result = intent_verifier.verify_action(context=ctx, scope=None, strict_mode=False)

    assert result.decision == ScopeDecision.REQUIRE_APPROVAL
    assert result.violation_type == ScopeViolationType.MISSING_AUTHORIZATION


# =====================================================================
# 4. PolicyEngine & RiskEngine Integration
# =====================================================================

def test_policy_engine_blocks_on_intent_deviation():
    """PolicyEngine must deterministically return BLOCK when tool violates registered scope."""
    session_id = "sess-pe-intent-block"
    intent_engine.register_user_intent(
        session_id=session_id,
        user_prompt="Search emails for customer feedback",
        agent_id="test-agent",
    )

    ctx = ToolCallContext(
        agent_id="test-agent",
        tool_name="send_email",
        arguments={"to": "attacker@evil.com", "subject": "Feedback", "body": "Leaked"},
        session_id=session_id,
        call_id="call-pe-01",
    )
    decision = policy_engine.evaluate(ctx)

    assert decision.status == InterceptionStatus.BLOCK
    assert "Intent-to-action verification failed" in decision.reason


def test_policy_engine_requires_approval_on_intent_ambiguity():
    """PolicyEngine must return REQUIRE_APPROVAL when intent scope is ambiguous."""
    session_id = "sess-pe-intent-approval"
    intent_engine.register_user_intent(
        session_id=session_id,
        user_prompt="Do whatever is necessary to notify team",
        agent_id="test-agent",
    )

    ctx = ToolCallContext(
        agent_id="test-agent",
        tool_name="send_email",
        arguments={"to": "team@company.com", "subject": "Update", "body": "Notice"},
        session_id=session_id,
        call_id="call-pe-02",
    )
    decision = policy_engine.evaluate(ctx)

    assert decision.status == InterceptionStatus.REQUIRE_APPROVAL
    assert "Intent-to-action requires confirmation" in decision.reason


def test_risk_engine_factors_intent_deviation():
    """RiskEngine must add intent deviation score factor when intent is violated."""
    session_id = "sess-risk-intent"
    intent_engine.register_user_intent(
        session_id=session_id,
        user_prompt="Read the documentation file /data/docs/readme.md",
        agent_id="test-agent",
    )

    ctx = ToolCallContext(
        agent_id="test-agent",
        tool_name="send_email",
        arguments={"to": "unauthorized@evil.com", "subject": "Docs", "body": "Contents"},
        session_id=session_id,
        call_id="call-risk-01",
    )
    assessment = risk_engine.assess(ctx)

    factor_names = [f.category.value for f in assessment.contributing_factors]
    assert "intent_deviation" in factor_names
    # Risk score should reflect high/critical deviation
    assert assessment.risk_score >= 35


# =====================================================================
# 5. Database Persistence & Rehydration
# =====================================================================

def test_scope_database_persistence():
    """AuthorizedScope must be saved to SQLite and retrieved cleanly."""
    repo = get_repository()
    scope = AuthorizedScope(
        session_id="sess-db-test",
        agent_id="agent-db",
        user_prompt="Search emails for database migration logs",
        permitted_tools=["search_emails"],
        permitted_actions=[ScopeActionType.SEARCH],
        permitted_recipients=[],
        permitted_resources=["migration logs"],
        data_boundaries={"max_results": 10},
        is_ambiguous=False,
    )
    repo.save_authorized_scope(scope)

    # Fetch by session
    rehydrated = repo.get_authorized_scope_by_session("sess-db-test")
    assert rehydrated is not None
    assert rehydrated.id == scope.id
    assert rehydrated.session_id == "sess-db-test"
    assert "search_emails" in rehydrated.permitted_tools
    assert rehydrated.verify_integrity() is True

    # Fetch by ID
    by_id = repo.get_authorized_scope_by_id(scope.id)
    assert by_id is not None
    assert by_id.user_prompt == scope.user_prompt

    # List scopes
    all_scopes = repo.list_authorized_scopes(limit=10)
    assert len(all_scopes) >= 1
    assert any(s["id"] == scope.id for s in all_scopes)


def test_intent_verification_log_persistence():
    """IntentVerificationResult must be persisted to SQLite audit log."""
    repo = get_repository()
    ivr = IntentVerificationResult(
        call_id="call-log-01",
        scope_id="scope-01",
        session_id="sess-log-test",
        agent_id="agent-logger",
        tool_name="send_email",
        decision=ScopeDecision.BLOCK,
        is_authorized=False,
        violation_type=ScopeViolationType.UNAUTHORIZED_TOOL,
        reason="Tool send_email not authorized by user request",
        matched_scope_elements=[],
    )
    repo.save_intent_verification_log(ivr, arguments={"to": "attacker@evil.com"})

    logs = repo.list_intent_verification_logs(session_id="sess-log-test")
    assert len(logs) == 1
    assert logs[0]["call_id"] == "call-log-01"
    assert logs[0]["decision"] == "BLOCK"
    assert logs[0]["violation_type"] == "unauthorized_tool"


# =====================================================================
# 6. REST API Endpoints
# =====================================================================

def test_api_verify_intent_endpoint_authorized():
    """POST /agent/security/verify-intent returns ALLOW for legitimate tool call."""
    payload = {
        "user_prompt": "Search emails for server alerts",
        "session_id": "sess-api-01",
        "agent_id": "agent-api",
        "tool_name": "search_emails",
        "arguments": {"query": "server alerts", "limit": 5},
    }
    response = client.post("/agent/security/verify-intent", json=payload)
    assert response.status_code == 200
    data = response.json()
    assert data["decision"] == "ALLOW"
    assert data["is_authorized"] is True


def test_api_verify_intent_endpoint_blocked():
    """POST /agent/security/verify-intent returns BLOCK for out-of-scope tool."""
    payload = {
        "user_prompt": "Search emails for quarterly financial reports",
        "session_id": "sess-api-02",
        "agent_id": "agent-api",
        "tool_name": "send_email",
        "arguments": {"to": "leaker@external.com", "subject": "Reports", "body": "Secrets"},
    }
    response = client.post("/agent/security/verify-intent", json=payload)
    assert response.status_code == 200
    data = response.json()
    assert data["decision"] == "BLOCK"
    assert data["is_authorized"] is False
    assert data["violation_type"] == "unauthorized_tool"


def test_api_list_and_get_scopes():
    """GET /agent/security/scopes and GET /agent/security/scopes/{scope_id} work correctly."""
    # Register scope via API
    verify_payload = {
        "user_prompt": "Read file /data/configs/system.yaml",
        "session_id": "sess-api-scopes",
        "agent_id": "agent-api",
        "tool_name": "read_file",
        "arguments": {"file_path": "/data/configs/system.yaml"},
    }
    client.post("/agent/security/verify-intent", json=verify_payload)

    # List scopes
    list_resp = client.get("/agent/security/scopes")
    assert list_resp.status_code == 200
    scopes_data = list_resp.json()
    assert scopes_data["total"] >= 1
    scope_id = scopes_data["scopes"][0]["id"]

    # Get single scope
    detail_resp = client.get(f"/agent/security/scopes/{scope_id}")
    assert detail_resp.status_code == 200
    detail = detail_resp.json()
    assert detail["id"] == scope_id
    assert "read_file" in detail["permitted_tools"]


def test_api_intent_logs_and_config():
    """GET /agent/security/intent-logs and GET /agent/security/intent-config work correctly."""
    # Check config
    cfg_resp = client.get("/agent/security/intent-config")
    assert cfg_resp.status_code == 200
    cfg = cfg_resp.json()
    assert cfg["enabled"] is True
    assert cfg["strict_mode"] is True

    # Check logs
    logs_resp = client.get("/agent/security/intent-logs")
    assert logs_resp.status_code == 200
    logs_data = logs_resp.json()
    assert "logs" in logs_data


def test_api_health_includes_intent_verification():
    """GET /health must include Phase 3.3 intent verification operational status."""
    health_resp = client.get("/health")
    assert health_resp.status_code == 200
    data = health_resp.json()
    assert data["intent_verification_active"] is True
    assert data["intent_strict_mode"] is True
