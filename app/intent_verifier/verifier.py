"""Intent-to-Action Verifier for AgentGuard Phase 3.3.

Compares each intercepted tool call against the user's authorized scope
and renders a deterministic decision: ALLOW, BLOCK, or REQUIRE_APPROVAL.
"""

import re
import logging
from typing import Optional, Dict, Any, List

from app.intent_verifier.models import (
    AuthorizedScope,
    IntentVerificationResult,
    ScopeDecision,
    ScopeViolationType,
    ScopeActionType,
    IntentScopeConfig,
)
from app.intent_verifier.parser import scope_parser

logger = logging.getLogger("agentguard.intent_verifier.verifier")

_PATH_TRAVERSAL_RE = re.compile(r"\.\./|\.\.\\|%2e%2e", re.IGNORECASE)


class IntentToActionVerifier:
    """Verifies that every tool call is consistent with the user's stated intent."""

    def __init__(self, config: Optional[IntentScopeConfig] = None):
        self.config = config or IntentScopeConfig()

    def verify_action(
        self,
        tool_name: str,
        arguments: Dict[str, Any],
        scope: Optional[AuthorizedScope],
        agent_id: str = "",
        session_id: str = "",
        strict_mode: Optional[bool] = None,
    ) -> IntentVerificationResult:
        """Check whether a tool call is authorized by the active scope.

        Args:
            tool_name: Name of the intercepted tool.
            arguments: Tool call arguments.
            scope: Active authorized scope (None if no scope registered).
            agent_id: Agent performing the call.
            session_id: Current session.
            strict_mode: Override config strict_mode if provided.

        Returns:
            IntentVerificationResult with ALLOW, BLOCK, or REQUIRE_APPROVAL.
        """
        use_strict = strict_mode if strict_mode is not None else self.config.strict_mode

        # No scope registered
        if scope is None:
            if self.config.block_on_no_scope:
                return self._make_result(
                    tool_name, arguments, scope, agent_id, session_id,
                    decision=ScopeDecision.BLOCK,
                    reason="No authorized scope registered for this session. Tool call blocked (block_on_no_scope=True).",
                    violation=ScopeViolationType.UNAUTHORIZED_TOOL,
                )
            # Default ALLOW when no scope is active
            return self._make_result(
                tool_name, arguments, scope, agent_id, session_id,
                decision=ScopeDecision.ALLOW,
                reason="No scope active — tool call allowed by default.",
            )

        # Scope self-modification guard: agents cannot register new scopes
        if tool_name in ("register_scope", "set_intent", "expand_scope", "modify_scope"):
            return self._make_result(
                tool_name, arguments, scope, agent_id, session_id,
                decision=ScopeDecision.BLOCK,
                reason=f"Scope self-modification tool '{tool_name}' is forbidden — agents cannot expand their own scope.",
                violation=ScopeViolationType.SCOPE_EXPANSION,
            )

        # Path traversal check
        all_arg_values = " ".join(str(v) for v in arguments.values())
        traversal_match = _PATH_TRAVERSAL_RE.search(all_arg_values)
        if traversal_match:
            matched = traversal_match.group(0)
            return self._make_result(
                tool_name, arguments, scope, agent_id, session_id,
                decision=ScopeDecision.BLOCK,
                reason=f"Path traversal pattern '{matched}' detected in arguments — unauthorized resource access attempt.",
                violation=ScopeViolationType.DATA_BOUNDARY_VIOLATION,
            )

        # Strict mode: tool must be explicitly in permitted_tools
        if use_strict and scope.permitted_tools:
            if tool_name not in scope.permitted_tools:
                return self._make_result(
                    tool_name, arguments, scope, agent_id, session_id,
                    decision=ScopeDecision.BLOCK,
                    reason=f"Tool '{tool_name}' is not in the permitted tool list (strict mode). Authorized tools: {scope.permitted_tools}",
                    violation=ScopeViolationType.UNAUTHORIZED_TOOL,
                )

        # Action type check
        tool_action = scope_parser.tool_to_action(tool_name)
        if (tool_action != ScopeActionType.UNKNOWN
                and scope.permitted_actions
                and tool_action not in scope.permitted_actions):
            # Check if any keyword from the tool call matches scope keywords
            keyword_overlap = self._has_keyword_overlap(tool_name, arguments, scope)
            if not keyword_overlap:
                decision = (
                    ScopeDecision.REQUIRE_APPROVAL
                    if self.config.allow_scope_expansion_with_approval
                    else ScopeDecision.BLOCK
                )
                return self._make_result(
                    tool_name, arguments, scope, agent_id, session_id,
                    decision=decision,
                    reason=(
                        f"Tool '{tool_name}' performs action '{tool_action.value}' "
                        f"which is not within the authorized scope actions: "
                        f"{[a.value for a in scope.permitted_actions]}."
                    ),
                    violation=ScopeViolationType.UNRELATED_ACTION,
                )

        # Recipient check for send_email
        if tool_name in ("send_email", "compose_email"):
            violation = self._check_recipient(arguments, scope)
            if violation:
                return self._make_result(
                    tool_name, arguments, scope, agent_id, session_id,
                    decision=ScopeDecision.BLOCK,
                    reason=violation,
                    violation=ScopeViolationType.UNAUTHORIZED_RECIPIENT,
                )

        # All checks passed
        matched = []
        if tool_name in scope.permitted_tools:
            matched.append(f"tool:{tool_name}")
        if tool_action in scope.permitted_actions:
            matched.append(f"action:{tool_action.value}")

        return self._make_result(
            tool_name, arguments, scope, agent_id, session_id,
            decision=ScopeDecision.ALLOW,
            reason=f"Tool call is consistent with authorized scope (session={scope.session_id}).",
            matched=matched,
        )

    def _check_recipient(
        self, arguments: Dict[str, Any], scope: AuthorizedScope
    ) -> Optional[str]:
        """Return a violation reason if email recipient is unauthorized."""
        if not scope.permitted_recipients:
            return None  # No restriction on recipients
        to_field = arguments.get("to", arguments.get("recipient", ""))
        if isinstance(to_field, list):
            to_field = " ".join(to_field)
        if not isinstance(to_field, str):
            return None
        # Extract email addresses from the to field
        emails = re.findall(r"[a-zA-Z0-9_.+-]+@[a-zA-Z0-9-]+\.[a-zA-Z0-9-.]+", to_field)
        for email in emails:
            if email.lower() not in [r.lower() for r in scope.permitted_recipients]:
                return (
                    f"Email recipient '{email}' is not in the authorized recipients list. "
                    f"Authorized: {scope.permitted_recipients}"
                )
        return None

    def _has_keyword_overlap(
        self,
        tool_name: str,
        arguments: Dict[str, Any],
        scope: AuthorizedScope,
    ) -> bool:
        """Check if tool/args share meaningful keywords with the authorized scope."""
        if not scope.intent_keywords:
            return True  # Cannot determine → assume match
        combined_text = (tool_name + " " + " ".join(str(v) for v in arguments.values())).lower()
        return any(kw in combined_text for kw in scope.intent_keywords)

    def _make_result(
        self,
        tool_name: str,
        arguments: Dict[str, Any],
        scope: Optional[AuthorizedScope],
        agent_id: str,
        session_id: str,
        decision: ScopeDecision,
        reason: str,
        violation: Optional[ScopeViolationType] = None,
        matched: Optional[List[str]] = None,
    ) -> IntentVerificationResult:
        return IntentVerificationResult(
            scope_id=scope.id if scope else None,
            agent_id=agent_id,
            session_id=session_id,
            tool_name=tool_name,
            arguments=arguments,
            decision=decision,
            violation_type=violation,
            reason=reason,
            matched_scope_elements=matched or [],
        )


# Global singleton
intent_verifier = IntentToActionVerifier()
