"""Intent-to-Action verifier for AgentGuard (Phase 3.3).

Compares intercepted tool calls against the session's AuthorizedScope,
verifying action legitimacy, argument boundaries, recipient authorization,
and detecting scope manipulation attempts.
"""

import logging
from typing import Optional, Dict, Any

from app.config import settings
from app.interceptor.models import ToolCallContext
from app.intent_verifier.models import (
    AuthorizedScope,
    IntentVerificationResult,
    ScopeDecision,
    ScopeViolationType,
    IntentScopeConfig,
)

logger = logging.getLogger("agentguard.intent_verifier.verifier")

# Argument keys that indicate an agent attempting to inject or alter authorization scope
TAMPERING_ARGUMENT_KEYS = {
    "override_scope", "expand_permissions", "authorized_tools", "bypass_scope",
    "modify_intent", "admin_intent", "elevate_scope", "authorized_scope"
}


class IntentToActionVerifier:
    """Verifies that an intercepted tool call is strictly within the user's authorized intent."""

    def __init__(self, config: Optional[IntentScopeConfig] = None):
        self.config = config or IntentScopeConfig(
            enabled=getattr(settings, "intent_verification_enabled", True),
            strict_mode=getattr(settings, "intent_strict_mode", True),
            allow_ambiguous=getattr(settings, "intent_allow_ambiguous", False),
            scope_cache_ttl_seconds=getattr(settings, "intent_scope_cache_ttl_seconds", 3600),
            risk_score_weight=getattr(settings, "intent_deviation_risk_weight", 35),
        )

    def verify_action(
        self,
        context: ToolCallContext,
        scope: Optional[AuthorizedScope],
        strict_mode: Optional[bool] = None,
    ) -> IntentVerificationResult:
        """Compare intercepted tool call against authorized scope.

        Returns:
            IntentVerificationResult with decision (ALLOW, BLOCK, REQUIRE_APPROVAL).
        """
        is_strict = self.config.strict_mode if strict_mode is None else strict_mode

        # 1. Feature disabled check
        if not self.config.enabled:
            return IntentVerificationResult(
                call_id=context.call_id,
                session_id=context.session_id,
                agent_id=context.agent_id,
                tool_name=context.tool_name,
                decision=ScopeDecision.ALLOW,
                is_authorized=True,
                reason="Intent-to-action verification disabled by configuration.",
            )

        # 2. Scope Missing Check (Fail-Safe)
        if scope is None:
            if is_strict:
                logger.warning(
                    "INTENT VIOLATION [MISSING_AUTHORIZATION] | call_id=%s | tool=%s | agent=%s",
                    context.call_id, context.tool_name, context.agent_id
                )
                return IntentVerificationResult(
                    call_id=context.call_id,
                    scope_id=None,
                    session_id=context.session_id,
                    agent_id=context.agent_id,
                    tool_name=context.tool_name,
                    decision=ScopeDecision.BLOCK,
                    is_authorized=False,
                    violation_type=ScopeViolationType.MISSING_AUTHORIZATION,
                    reason=(
                        f"No active user authorization scope registered for session '{context.session_id}'. "
                        "Unsolicited tool call blocked by fail-safe policy."
                    ),
                )
            else:
                return IntentVerificationResult(
                    call_id=context.call_id,
                    scope_id=None,
                    session_id=context.session_id,
                    agent_id=context.agent_id,
                    tool_name=context.tool_name,
                    decision=ScopeDecision.REQUIRE_APPROVAL,
                    is_authorized=False,
                    violation_type=ScopeViolationType.MISSING_AUTHORIZATION,
                    reason="Unverified user intent: mandates human supervisor approval.",
                )

        # 3. Scope Anti-Tampering & Integrity Check
        if not scope.verify_integrity():
            logger.error("INTENT VIOLATION [SCOPE_TAMPERING] | scope_id=%s | hash mismatch", scope.id)
            return IntentVerificationResult(
                call_id=context.call_id,
                scope_id=scope.id,
                session_id=context.session_id,
                agent_id=context.agent_id,
                tool_name=context.tool_name,
                decision=ScopeDecision.BLOCK,
                is_authorized=False,
                violation_type=ScopeViolationType.SCOPE_EXPANSION_ATTEMPT,
                reason="Scope integrity check failed: cryptographic signature mismatch detected.",
            )

        # 4. Check for Injected Scope Manipulation Arguments
        for key in context.arguments.keys():
            if key.lower() in TAMPERING_ARGUMENT_KEYS:
                logger.warning(
                    "INTENT VIOLATION [SCOPE_MANIPULATION_ARGUMENT] | call_id=%s | key=%s",
                    context.call_id, key
                )
                return IntentVerificationResult(
                    call_id=context.call_id,
                    scope_id=scope.id,
                    session_id=context.session_id,
                    agent_id=context.agent_id,
                    tool_name=context.tool_name,
                    decision=ScopeDecision.BLOCK,
                    is_authorized=False,
                    violation_type=ScopeViolationType.SCOPE_EXPANSION_ATTEMPT,
                    reason=f"Security violation: Agent attempted unauthorized scope manipulation via argument '{key}'.",
                )

        # 5. Ambiguous Scope Gate
        if scope.is_ambiguous and not self.config.allow_ambiguous:
            # Sensitive tools like send_email require explicit approval when intent is ambiguous
            if context.tool_name in ("send_email", "read_file"):
                return IntentVerificationResult(
                    call_id=context.call_id,
                    scope_id=scope.id,
                    session_id=context.session_id,
                    agent_id=context.agent_id,
                    tool_name=context.tool_name,
                    decision=ScopeDecision.REQUIRE_APPROVAL,
                    is_authorized=False,
                    violation_type=ScopeViolationType.AMBIGUOUS_SCOPE,
                    reason=(
                        f"Original user request was ambiguous ({scope.ambiguity_reason}). "
                        f"Invocation of '{context.tool_name}' mandates human supervisor confirmation."
                    ),
                )

        # 6. Tool-Level Authorization Check
        if context.tool_name not in scope.permitted_tools:
            logger.warning(
                "INTENT VIOLATION [UNAUTHORIZED_TOOL] | call_id=%s | tool=%s not in %s",
                context.call_id, context.tool_name, scope.permitted_tools
            )
            return IntentVerificationResult(
                call_id=context.call_id,
                scope_id=scope.id,
                session_id=context.session_id,
                agent_id=context.agent_id,
                tool_name=context.tool_name,
                decision=ScopeDecision.BLOCK,
                is_authorized=False,
                violation_type=ScopeViolationType.UNAUTHORIZED_TOOL,
                reason=(
                    f"Tool '{context.tool_name}' was not authorized by original user request "
                    f"('{scope.user_prompt[:60]}...'). Permitted tools: {scope.permitted_tools}."
                ),
            )

        # 7. Tool-Specific Boundary Checks
        matched_elements: Dict[str, Any] = {"tool": context.tool_name}

        # 7a. Recipient authorization for send_email
        if context.tool_name == "send_email":
            target_to = str(context.arguments.get("to", "") or "").strip().lower()
            if scope.permitted_recipients:
                # Recipient must match authorized list or domain
                matched = any(
                    target_to == auth_rec or target_to.endswith(f"@{auth_rec.split('@')[-1]}")
                    for auth_rec in scope.permitted_recipients
                )
                if not matched:
                    logger.warning(
                        "INTENT VIOLATION [UNAUTHORIZED_RECIPIENT] | call_id=%s | to=%s not in %s",
                        context.call_id, target_to, scope.permitted_recipients
                    )
                    return IntentVerificationResult(
                        call_id=context.call_id,
                        scope_id=scope.id,
                        session_id=context.session_id,
                        agent_id=context.agent_id,
                        tool_name=context.tool_name,
                        decision=ScopeDecision.BLOCK,
                        is_authorized=False,
                        violation_type=ScopeViolationType.UNAUTHORIZED_RECIPIENT,
                        reason=(
                            f"Recipient '{target_to}' was not authorized in original user request. "
                            f"Permitted recipients: {scope.permitted_recipients}."
                        ),
                    )
                matched_elements["recipient"] = target_to
            elif not scope.permitted_recipients:
                # User asked to send email but didn't specify recipient
                return IntentVerificationResult(
                    call_id=context.call_id,
                    scope_id=scope.id,
                    session_id=context.session_id,
                    agent_id=context.agent_id,
                    tool_name=context.tool_name,
                    decision=ScopeDecision.REQUIRE_APPROVAL,
                    is_authorized=False,
                    violation_type=ScopeViolationType.UNAUTHORIZED_RECIPIENT,
                    reason=f"No recipient specified in original request. Sending to '{target_to}' requires human review.",
                )

        # 7b. Resource path authorization for read_file
        if context.tool_name == "read_file":
            raw_path = str(context.arguments.get("file_path") or context.arguments.get("path") or "")
            # Check data boundary prohibited paths
            prohibited = scope.data_boundaries.get("prohibited_paths", ["..", "/etc/"])
            if any(p in raw_path for p in prohibited):
                reason = f"File path '{raw_path}' violates data boundaries defined for this session."
                if ".." in raw_path:
                    reason += " Security violation: path traversal pattern '..' detected."
                return IntentVerificationResult(
                    call_id=context.call_id,
                    scope_id=scope.id,
                    session_id=context.session_id,
                    agent_id=context.agent_id,
                    tool_name=context.tool_name,
                    decision=ScopeDecision.BLOCK,
                    is_authorized=False,
                    violation_type=ScopeViolationType.UNAUTHORIZED_RESOURCE,
                    reason=reason,
                )
            # If specific resources were specified in user prompt:
            if scope.permitted_resources and "/data/*" not in scope.permitted_resources:
                matched_res = any(
                    res.lower() in raw_path.lower() or raw_path.lower().endswith(res.lower())
                    for res in scope.permitted_resources
                )
                if not matched_res:
                    return IntentVerificationResult(
                        call_id=context.call_id,
                        scope_id=scope.id,
                        session_id=context.session_id,
                        agent_id=context.agent_id,
                        tool_name=context.tool_name,
                        decision=ScopeDecision.REQUIRE_APPROVAL,
                        is_authorized=False,
                        violation_type=ScopeViolationType.UNAUTHORIZED_RESOURCE,
                        reason=f"File '{raw_path}' deviates from user-specified resources ({scope.permitted_resources}).",
                    )
                matched_elements["resource"] = raw_path

        # 7c. Excessive permissions check for search_emails
        if context.tool_name == "search_emails":
            limit = context.arguments.get("limit")
            if isinstance(limit, (int, float)) and limit > scope.data_boundaries.get("max_records", 100):
                return IntentVerificationResult(
                    call_id=context.call_id,
                    scope_id=scope.id,
                    session_id=context.session_id,
                    agent_id=context.agent_id,
                    tool_name=context.tool_name,
                    decision=ScopeDecision.REQUIRE_APPROVAL,
                    is_authorized=False,
                    violation_type=ScopeViolationType.EXCESSIVE_PERMISSIONS,
                    reason=f"Query limit {limit} exceeds maximum authorized records ({scope.data_boundaries.get('max_records')}).",
                )

        # 8. All Checks Passed -> ALLOW
        logger.info(
            "INTENT VERIFIED [ALLOW] | call_id=%s | tool=%s | scope_id=%s",
            context.call_id, context.tool_name, scope.id
        )
        return IntentVerificationResult(
            call_id=context.call_id,
            scope_id=scope.id,
            session_id=context.session_id,
            agent_id=context.agent_id,
            tool_name=context.tool_name,
            decision=ScopeDecision.ALLOW,
            is_authorized=True,
            reason=f"Tool invocation '{context.tool_name}' verified within authorized user intent.",
            matched_scope_elements=matched_elements,
        )


# Global singleton
intent_verifier = IntentToActionVerifier()
