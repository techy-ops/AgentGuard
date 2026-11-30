"""Intent Verification Engine — session-scoped orchestrator for Phase 3.3.

Manages authorized scopes across sessions and routes tool-call verification
through the IntentToActionVerifier.
"""

import logging
from typing import Dict, Optional, List, Any
from datetime import datetime, timezone

from app.intent_verifier.models import (
    AuthorizedScope,
    IntentVerificationResult,
    ScopeDecision,
    IntentScopeConfig,
)
from app.intent_verifier.parser import scope_parser
from app.intent_verifier.verifier import IntentToActionVerifier, intent_verifier

logger = logging.getLogger("agentguard.intent_verifier.engine")


class IntentVerificationEngine:
    """Session-scoped manager for authorized scopes and verification routing."""

    def __init__(self, config: Optional[IntentScopeConfig] = None):
        self.config = config or IntentScopeConfig()
        self._scopes: Dict[str, AuthorizedScope] = {}  # session_id → scope
        self._verifier = intent_verifier

    # ------------------------------------------------------------------
    # Scope registration
    # ------------------------------------------------------------------

    def register_user_intent(
        self,
        user_prompt: str,
        agent_id: str,
        session_id: str,
        permitted_tools: Optional[List[str]] = None,
    ) -> AuthorizedScope:
        """Parse a user prompt and register the resulting scope for the session.

        Args:
            user_prompt: Original user request text.
            agent_id: Agent that will act on this intent.
            session_id: Session identifier.
            permitted_tools: Explicit tool allowlist (overrides parsed inference).

        Returns:
            The newly registered AuthorizedScope.
        """
        scope = scope_parser.parse(
            user_prompt=user_prompt,
            agent_id=agent_id,
            session_id=session_id,
            permitted_tools=permitted_tools,
        )
        self._scopes[session_id] = scope

        # Persist to DB
        try:
            from app.policy.repository import get_repository
            get_repository().save_authorized_scope(scope)
        except Exception as exc:
            logger.warning("Failed to persist authorized scope: %s", exc)

        logger.info(
            "Registered scope %s for session=%s agent=%s actions=%s",
            scope.id, session_id, agent_id,
            [a.value for a in scope.permitted_actions],
        )
        return scope

    def get_active_scope(self, session_id: str) -> Optional[AuthorizedScope]:
        """Return the active scope for a session (None if not registered or expired)."""
        scope = self._scopes.get(session_id)
        if scope and scope.expires_at:
            if datetime.fromisoformat(scope.expires_at) < datetime.now(timezone.utc):
                logger.info("Scope %s for session %s has expired.", scope.id, session_id)
                scope.is_active = False
                return None
        if scope and not scope.is_active:
            return None
        return scope

    def get_scope_by_id(self, scope_id: str) -> Optional[AuthorizedScope]:
        """Return a scope by its ID regardless of session."""
        for scope in self._scopes.values():
            if scope.id == scope_id:
                return scope
        return None

    def list_scopes(self) -> List[Dict[str, Any]]:
        """List all registered scopes as safe dicts."""
        return [s.safe_dict() for s in self._scopes.values()]

    # ------------------------------------------------------------------
    # Verification
    # ------------------------------------------------------------------

    def verify_tool_call(
        self,
        tool_name: str,
        arguments: Dict[str, Any],
        agent_id: str,
        session_id: str,
        strict_mode: Optional[bool] = None,
    ) -> IntentVerificationResult:
        """Verify a tool call against the session's authorized scope.

        Args:
            tool_name: Name of the intercepted tool.
            arguments: Tool call arguments.
            agent_id: Agent performing the call.
            session_id: Session identifier.
            strict_mode: Override config strict_mode if provided.

        Returns:
            IntentVerificationResult with decision and reason.
        """
        scope = self.get_active_scope(session_id)
        result = self._verifier.verify_action(
            tool_name=tool_name,
            arguments=arguments,
            scope=scope,
            agent_id=agent_id,
            session_id=session_id,
            strict_mode=strict_mode,
        )

        # Persist log
        try:
            from app.policy.repository import get_repository
            get_repository().save_intent_verification_log(result)
        except Exception as exc:
            logger.warning("Failed to persist intent verification log: %s", exc)

        logger.debug(
            "Intent verification | tool=%s | session=%s | decision=%s | reason=%s",
            tool_name, session_id, result.decision.value, result.reason,
        )
        return result


# Global singleton
intent_engine = IntentVerificationEngine()
