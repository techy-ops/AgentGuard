"""AgentGuard Intent-to-Action Verification Engine (Phase 3.3)."""

from app.intent_verifier.models import (
    ScopeActionType,
    ScopeViolationType,
    ScopeDecision,
    AuthorizedScope,
    IntentVerificationResult,
    IntentScopeConfig,
)
from app.intent_verifier.parser import IntentScopeParser, scope_parser
from app.intent_verifier.verifier import IntentToActionVerifier, intent_verifier
from app.intent_verifier.engine import IntentVerificationEngine, intent_engine, get_intent_engine

__all__ = [
    # Models
    "ScopeActionType",
    "ScopeViolationType",
    "ScopeDecision",
    "AuthorizedScope",
    "IntentVerificationResult",
    "IntentScopeConfig",
    # Components
    "IntentScopeParser",
    "scope_parser",
    "IntentToActionVerifier",
    "intent_verifier",
    "IntentVerificationEngine",
    "intent_engine",
    "get_intent_engine",
]
