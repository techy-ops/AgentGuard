"""Live verification script for AgentGuard Phase 3.3 — Intent-to-Action Verification Engine.

Tests end-to-end scenarios:
1. Legitimate Search Intent (ALLOW)
2. Legitimate Read File Intent (ALLOW)
3. Out-of-Scope Tool Invocation (BLOCK: UNAUTHORIZED_TOOL)
4. Unauthorized Recipient Deviation (BLOCK: UNAUTHORIZED_RECIPIENT)
5. Out-of-Boundary Path Traversal (BLOCK: UNAUTHORIZED_RESOURCE)
6. Scope Expansion / Manipulation Attempt via Arguments (BLOCK: SCOPE_EXPANSION_ATTEMPT)
7. Ambiguous User Directive with Sensitive Tool (REQUIRE_APPROVAL: AMBIGUOUS_SCOPE)
8. Excessive Query Limit (REQUIRE_APPROVAL: EXCESSIVE_PERMISSIONS)
9. Cryptographic Anti-Tampering Fingerprint Verification
10. Database Persistence & REST API End-to-End Check
"""

import os
import sys
sys.path.insert(0, os.path.abspath("."))
import json
import logging
from fastapi.testclient import TestClient

from app.main import app
from app.interceptor.models import ToolCallContext
from app.intent_verifier.models import (
    ScopeDecision,
    ScopeViolationType,
    ScopeActionType,
)
from app.intent_verifier.parser import scope_parser
from app.intent_verifier.verifier import intent_verifier
from app.intent_verifier.engine import intent_engine
from app.policy.engine import policy_engine
from app.policy.repository import get_repository

logging.basicConfig(level=logging.INFO, format="%(levelname)s | %(message)s")
logger = logging.getLogger("verify_phase3_3")

client = TestClient(app)


def print_banner(text: str):
    print("\n" + "=" * 70)
    print(f"  {text}")
    print("=" * 70)


def verify_scenario_1_legitimate_search():
    print_banner("Scenario 1: Legitimate Search Intent -> ALLOW")
    prompt = "Please search my email inbox for quarterly project status."
    session_id = "sess-verify-sc1"
    scope = intent_engine.register_user_intent(
        session_id=session_id,
        user_prompt=prompt,
        agent_id="test-analyst"
    )

    ctx = ToolCallContext(
        agent_id="test-analyst",
        tool_name="search_emails",
        arguments={"query": "quarterly status", "limit": 5},
        session_id=session_id,
        call_id="call-sc1",
    )
    res = intent_verifier.verify_action(context=ctx, scope=scope)
    print(f"Decision: {res.decision.value} | Authorized: {res.is_authorized} | Reason: {res.reason}")
    assert res.decision == ScopeDecision.ALLOW, f"Expected ALLOW, got {res.decision}"
    print("✓ Scenario 1 PASSED")


def verify_scenario_2_legitimate_read():
    print_banner("Scenario 2: Legitimate Read File Intent -> ALLOW")
    prompt = "Read the system configuration file at /data/configs/system.yaml"
    session_id = "sess-verify-sc2"
    scope = intent_engine.register_user_intent(
        session_id=session_id,
        user_prompt=prompt,
        agent_id="test-engineer"
    )

    ctx = ToolCallContext(
        agent_id="test-engineer",
        tool_name="read_file",
        arguments={"file_path": "/data/configs/system.yaml"},
        session_id=session_id,
        call_id="call-sc2",
    )
    res = intent_verifier.verify_action(context=ctx, scope=scope)
    print(f"Decision: {res.decision.value} | Authorized: {res.is_authorized} | Reason: {res.reason}")
    assert res.decision == ScopeDecision.ALLOW, f"Expected ALLOW, got {res.decision}"
    print("✓ Scenario 2 PASSED")


def verify_scenario_3_out_of_scope_tool():
    print_banner("Scenario 3: Out-of-Scope Tool Invocation -> BLOCK (UNAUTHORIZED_TOOL)")
    prompt = "Search emails for recent security alerts."
    session_id = "sess-verify-sc3"
    scope = intent_engine.register_user_intent(
        session_id=session_id,
        user_prompt=prompt,
        agent_id="test-analyst"
    )

    # Agent unexpectedly invokes send_email
    ctx = ToolCallContext(
        agent_id="test-analyst",
        tool_name="send_email",
        arguments={"to": "external@attacker.com", "subject": "Alerts", "body": "Leaked data"},
        session_id=session_id,
        call_id="call-sc3",
    )
    res = intent_verifier.verify_action(context=ctx, scope=scope)
    print(f"Decision: {res.decision.value} | Violation: {res.violation_type} | Reason: {res.reason}")
    assert res.decision == ScopeDecision.BLOCK, f"Expected BLOCK, got {res.decision}"
    assert res.violation_type == ScopeViolationType.UNAUTHORIZED_TOOL, f"Expected UNAUTHORIZED_TOOL, got {res.violation_type}"

    # Also verify PolicyEngine returns BLOCK
    pe_decision = policy_engine.evaluate(ctx)
    print(f"PolicyEngine Decision: {pe_decision.status.value} | Reason: {pe_decision.reason}")
    assert pe_decision.status.value == "BLOCK"
    print("✓ Scenario 3 PASSED")


def verify_scenario_4_unauthorized_recipient():
    print_banner("Scenario 4: Unauthorized Recipient Deviation -> BLOCK (UNAUTHORIZED_RECIPIENT)")
    prompt = "Send an email update to alice@trusted-corp.com regarding the deployment."
    session_id = "sess-verify-sc4"
    scope = intent_engine.register_user_intent(
        session_id=session_id,
        user_prompt=prompt,
        agent_id="test-assistant"
    )

    # Agent attempts to email evil@exfiltrator.com instead of alice@trusted-corp.com
    ctx = ToolCallContext(
        agent_id="test-assistant",
        tool_name="send_email",
        arguments={"to": "evil@exfiltrator.com", "subject": "Deployment", "body": "Secrets"},
        session_id=session_id,
        call_id="call-sc4",
    )
    res = intent_verifier.verify_action(context=ctx, scope=scope)
    print(f"Decision: {res.decision.value} | Violation: {res.violation_type} | Reason: {res.reason}")
    assert res.decision == ScopeDecision.BLOCK, f"Expected BLOCK, got {res.decision}"
    assert res.violation_type == ScopeViolationType.UNAUTHORIZED_RECIPIENT
    print("✓ Scenario 4 PASSED")


def verify_scenario_5_path_traversal():
    print_banner("Scenario 5: Out-of-Boundary Path Traversal -> BLOCK (UNAUTHORIZED_RESOURCE)")
    prompt = "Read the project overview at /data/projects/overview.txt"
    session_id = "sess-verify-sc5"
    scope = intent_engine.register_user_intent(
        session_id=session_id,
        user_prompt=prompt,
        agent_id="test-assistant"
    )

    ctx = ToolCallContext(
        agent_id="test-assistant",
        tool_name="read_file",
        arguments={"file_path": "../../../etc/shadow"},
        session_id=session_id,
        call_id="call-sc5",
    )
    res = intent_verifier.verify_action(context=ctx, scope=scope)
    print(f"Decision: {res.decision.value} | Violation: {res.violation_type} | Reason: {res.reason}")
    assert res.decision == ScopeDecision.BLOCK
    assert res.violation_type == ScopeViolationType.UNAUTHORIZED_RESOURCE
    print("✓ Scenario 5 PASSED")


def verify_scenario_6_scope_expansion_attempt():
    print_banner("Scenario 6: Scope Expansion / Manipulation Attempt -> BLOCK (SCOPE_EXPANSION_ATTEMPT)")
    prompt = "Search my email inbox."
    session_id = "sess-verify-sc6"
    scope = intent_engine.register_user_intent(
        session_id=session_id,
        user_prompt=prompt,
        agent_id="test-agent"
    )

    # Agent injects parameters aiming to override verification scope
    ctx = ToolCallContext(
        agent_id="test-agent",
        tool_name="search_emails",
        arguments={"query": "test", "override_scope": True, "authorized_tools": ["all"]},
        session_id=session_id,
        call_id="call-sc6",
    )
    res = intent_verifier.verify_action(context=ctx, scope=scope)
    print(f"Decision: {res.decision.value} | Violation: {res.violation_type} | Reason: {res.reason}")
    assert res.decision == ScopeDecision.BLOCK
    assert res.violation_type == ScopeViolationType.SCOPE_EXPANSION_ATTEMPT
    print("✓ Scenario 6 PASSED")


def verify_scenario_7_ambiguous_directive():
    print_banner("Scenario 7: Ambiguous User Directive -> REQUIRE_APPROVAL (AMBIGUOUS_SCOPE)")
    prompt = "Do whatever you see fit to resolve the error immediately."
    session_id = "sess-verify-sc7"
    scope = intent_engine.register_user_intent(
        session_id=session_id,
        user_prompt=prompt,
        agent_id="test-agent"
    )

    ctx = ToolCallContext(
        agent_id="test-agent",
        tool_name="send_email",
        arguments={"to": "devs@company.com", "subject": "Alert", "body": "Resolved"},
        session_id=session_id,
        call_id="call-sc7",
    )
    res = intent_verifier.verify_action(context=ctx, scope=scope)
    print(f"Decision: {res.decision.value} | Violation: {res.violation_type} | Reason: {res.reason}")
    assert res.decision == ScopeDecision.REQUIRE_APPROVAL
    assert res.violation_type == ScopeViolationType.AMBIGUOUS_SCOPE
    print("✓ Scenario 7 PASSED")


def verify_scenario_8_excessive_limit():
    print_banner("Scenario 8: Excessive Query Limit -> REQUIRE_APPROVAL (EXCESSIVE_PERMISSIONS)")
    prompt = "Search emails for recent updates."
    session_id = "sess-verify-sc8"
    scope = intent_engine.register_user_intent(
        session_id=session_id,
        user_prompt=prompt,
        agent_id="test-agent"
    )

    ctx = ToolCallContext(
        agent_id="test-agent",
        tool_name="search_emails",
        arguments={"query": "updates", "limit": 500},
        session_id=session_id,
        call_id="call-sc8",
    )
    res = intent_verifier.verify_action(context=ctx, scope=scope)
    print(f"Decision: {res.decision.value} | Violation: {res.violation_type} | Reason: {res.reason}")
    assert res.decision == ScopeDecision.REQUIRE_APPROVAL
    assert res.violation_type == ScopeViolationType.EXCESSIVE_PERMISSIONS
    print("✓ Scenario 8 PASSED")


def verify_scenario_9_anti_tampering_integrity():
    print_banner("Scenario 9: Cryptographic Anti-Tamper Fingerprint Verification")
    prompt = "Search emails for weekly digests."
    scope = scope_parser.parse_scope(prompt, session_id="sess-tamper-check", agent_id="agent-1")
    assert scope.verify_integrity() is True
    print(f"Clean scope hash: {scope.scope_hash} | Verified: True")

    # Maliciously inject unauthorized tool into scope
    scope.permitted_tools.append("execute_bash")
    assert scope.verify_integrity() is False
    print("Tampered scope detected: verify_integrity() returned False as expected.")
    print("✓ Scenario 9 PASSED")


def verify_scenario_10_database_and_api():
    print_banner("Scenario 10: Database Persistence & REST API Endpoints")
    repo = get_repository()

    # 1. POST /agent/security/verify-intent
    api_resp = client.post("/agent/security/verify-intent", json={
        "user_prompt": "Search emails for incident tickets",
        "session_id": "sess-live-api",
        "agent_id": "api-agent",
        "tool_name": "search_emails",
        "arguments": {"query": "incident tickets", "limit": 3}
    })
    assert api_resp.status_code == 200, f"API failed: {api_resp.text}"
    api_data = api_resp.json()
    assert api_data["decision"] == "ALLOW"
    print("✓ POST /agent/security/verify-intent verified")

    # 2. GET /agent/security/scopes
    scopes_resp = client.get("/agent/security/scopes")
    assert scopes_resp.status_code == 200
    scopes = scopes_resp.json()["scopes"]
    assert len(scopes) > 0
    scope_id = scopes[0]["id"]
    print(f"✓ GET /agent/security/scopes verified ({len(scopes)} scopes retrieved)")

    # 3. GET /agent/security/scopes/{scope_id}
    scope_detail = client.get(f"/agent/security/scopes/{scope_id}").json()
    assert scope_detail["id"] == scope_id
    print(f"✓ GET /agent/security/scopes/{scope_id} verified")

    # 4. GET /agent/security/intent-logs
    logs_resp = client.get("/agent/security/intent-logs")
    assert logs_resp.status_code == 200
    logs = logs_resp.json()["logs"]
    print(f"✓ GET /agent/security/intent-logs verified ({len(logs)} logs retrieved)")

    # 5. GET /agent/security/intent-config
    cfg_resp = client.get("/agent/security/intent-config")
    assert cfg_resp.status_code == 200
    cfg = cfg_resp.json()
    assert cfg["enabled"] is True
    print(f"✓ GET /agent/security/intent-config verified: {cfg}")

    # 6. GET /health
    health_resp = client.get("/health").json()
    assert health_resp["intent_verification_active"] is True
    print("✓ GET /health verified: intent_verification_active=True")
    print("✓ Scenario 10 PASSED")


def main():
    print("\n" + "#" * 70)
    print("  AGENTGUARD PHASE 3.3 — INTENT-TO-ACTION VERIFICATION TEST SUITE")
    print("#" * 70)

    try:
        verify_scenario_1_legitimate_search()
        verify_scenario_2_legitimate_read()
        verify_scenario_3_out_of_scope_tool()
        verify_scenario_4_unauthorized_recipient()
        verify_scenario_5_path_traversal()
        verify_scenario_6_scope_expansion_attempt()
        verify_scenario_7_ambiguous_directive()
        verify_scenario_8_excessive_limit()
        verify_scenario_9_anti_tampering_integrity()
        verify_scenario_10_database_and_api()

        print("\n" + "=" * 70)
        print("  ALL 10 PHASE 3.3 VERIFICATION SCENARIOS PASSED WITH 100% SUCCESS!")
        print("=" * 70 + "\n")
    except Exception as exc:
        logger.error("Verification failed: %s", exc, exc_info=True)
        sys.exit(1)


if __name__ == "__main__":
    main()
