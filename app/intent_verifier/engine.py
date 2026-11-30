"""High-level Intent Verification Engine for AgentGuard (Phase 3.3).

Coordinates user request registration, session authorization caching,
persistence, and tool call intent verification.
"""

import logging
from typing import Optional, Dict, Any, List
from threading import Lock

from app.config import settings
from app.interceptor.models import ToolCallContext
from app.intent_verifier.models import (
    AuthorizedScope,
    IntentVerificationResult,
    IntentScopeConfig,
)
from app.intent_verifier.parser import scope_parser
from app.intent_verifier.verifier import intent_verifier

logger = logging.getLogger("agentguard.intent_verifier.engine")


class IntentVerificationEngine:
    """Manages active session authorization scopes and runs intent-to-action checks."""

    def __init__(self, config: Optional[IntentScopeConfig] = None):
        self.config = config or IntentScopeConfig(
            enabled=getattr(settings, "intent_verification_enabled", True),
            strict_mode=getattr(settings, "intent_strict_mode", True),
            allow_ambiguous=getattr(settings, "intent_allow_ambiguous", False),
            scope_cache_ttl_seconds=getattr(settings, "intent_scope_cache_ttl_seconds", 3600),
            risk_score_weight=getattr(settings, "intent_deviation_risk_weight", 35),
        )
        self._lock = Lock()
        self._session_scopes: Dict[str, AuthorizedScope] = {}

    def register_user_intent(
        self,
        session_id: str,
        user_prompt: str,
        agent_id: str = "agentguard-agent",
        metadata: Optional[Dict[str, Any]] = None,
    ) -> AuthorizedScope:
        """Parse original user request, establish immutable scope, and register for session.

        Args:
            session_id: Unique session ID correlating user interaction and tool calls.
            user_prompt: Verbatim prompt from human user.
            agent_id: Target agent identity.
            metadata: Optional telemetry or security context.

        Returns:
            AuthorizedScope object with cryptographic integrity hash.
        """
        scope = scope_parser.parse_scope(
            user_prompt=user_prompt,
            session_id=session_id,
            agent_id=agent_id,
            advisory_metadata=metadata,
        )

        with self._lock:
            self._session_scopes[session_id] = scope

        # Persist to database
        try:
            from app.policy.repository import get_repository
            repo = get_repository()
            repo.save_authorized_scope(scope)
        except Exception as exc:
            logger.warning("Failed persisting authorized scope %s to DB: %s", scope.id, exc)

        return scope

    def get_active_scope(self, session_id: str) -> Optional[AuthorizedScope]:
        """Retrieve the authorized scope for a given session."""
        with self._lock:
            cached = self._session_scopes.get(session_id)
            if cached:
                return cached

        # Fallback to database
        try:
            from app.policy.repository import get_repository
            repo = get_repository()
            scope = repo.get_authorized_scope_by_session(session_id)
            if scope:
                with self._lock:
                    self._session_scopes[session_id] = scope
                return scope
        except Exception as exc:
            logger.warning("Error fetching scope from DB for session %s: %s", session_id, exc)

        return None

    def verify_tool_call(self, context: ToolCallContext) -> IntentVerificationResult:
        """Verify intercepted tool call against session's authorized scope.

        Logs decision to audit repository and returns structured result.
        """
        scope = self.get_active_scope(context.session_id)
        if scope is None and context.security_context and "user_prompt" in context.security_context:
            prompt = context.security_context["user_prompt"]
            scope = self.register_user_intent(
                session_id=context.session_id,
                user_prompt=prompt,
                agent_id=context.agent_id,
                metadata=context.security_context,
            )

        result = intent_verifier.verify_action(context=context, scope=scope)

        # Record audit log in repository
        try:
            from app.policy.repository import get_repository
            repo = get_repository()
            repo.save_intent_verification_log(result)
        except Exception as exc:
            logger.warning("Failed saving intent verification log for call %s: %s", context.call_id, exc)

        return result

    def get_scope_by_id(self, scope_id: str) -> Optional[AuthorizedScope]:
        """Fetch scope by unique ID."""
        try:
            from app.policy.repository import get_repository
            repo = get_repository()
            return repo.get_authorized_scope_by_id(scope_id)
        except Exception as exc:
            logger.error("Error fetching scope %s: %s", scope_id, exc)
            return None

    def list_scopes(self, limit: int = 50) -> List[Dict[str, Any]]:
        """List past authorized scopes."""
        try:
            from app.policy.repository import get_repository
            repo = get_repository()
            return repo.list_authorized_scopes(limit=limit)
        except Exception as exc:
            logger.error("Error listing authorized scopes: %s", exc)
            return []


# Global singleton
intent_engine = IntentVerificationEngine()


def get_intent_engine() -> IntentVerificationEngine:
    """Retrieve global IntentVerificationEngine instance."""
    return intent_engine
