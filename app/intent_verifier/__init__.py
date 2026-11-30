"""Intent Verifier package — AgentGuard Phase 3.3."""

from app.intent_verifier.models import (
    AuthorizedScope,
    IntentVerificationResult,
    ScopeDecision,
    ScopeViolationType,
    ScopeActionType,
    IntentScopeConfig,
)
from app.intent_verifier.parser import IntentScopeParser, scope_parser
from app.intent_verifier.verifier import IntentToActionVerifier, intent_verifier
from app.intent_verifier.engine import IntentVerificationEngine, intent_engine

__all__ = [
    "AuthorizedScope",
    "IntentVerificationResult",
    "ScopeDecision",
    "ScopeViolationType",
    "ScopeActionType",
    "IntentScopeConfig",
    "IntentScopeParser",
    "scope_parser",
    "IntentToActionVerifier",
    "intent_verifier",
    "IntentVerificationEngine",
    "intent_engine",
]
