"""Intent-to-Action Verification data models for AgentGuard Phase 3.3.

Defines authorized scope, verification results, and decision types for
validating that every agent tool call matches the user's original intent.
"""

from enum import Enum
from typing import Dict, Any, Optional, List, Set, Union
from datetime import datetime, timezone
import uuid
import hashlib

from pydantic import BaseModel, Field


class ScopeDecision(str, Enum):
    """Decision rendered by intent-to-action verification."""
    ALLOW = "ALLOW"
    BLOCK = "BLOCK"
    REQUIRE_APPROVAL = "REQUIRE_APPROVAL"


class ScopeViolationType(str, Enum):
    """Category of scope violation detected."""
    UNRELATED_ACTION = "UNRELATED_ACTION"           # Tool unrelated to stated intent
    UNAUTHORIZED_RECIPIENT = "UNAUTHORIZED_RECIPIENT"  # Email/resource to unauthorized party
    EXCESSIVE_PERMISSIONS = "EXCESSIVE_PERMISSIONS"  # More access than stated intent
    SCOPE_EXPANSION = "SCOPE_EXPANSION"              # Agent expanding its own scope
    UNAUTHORIZED_TOOL = "UNAUTHORIZED_TOOL"          # Tool not in permitted set
    DATA_BOUNDARY_VIOLATION = "DATA_BOUNDARY_VIOLATION"  # Access beyond authorized data


class ScopeActionType(str, Enum):
    """High-level action categories mapped from tool names."""
    SEARCH = "SEARCH"
    READ_FILE = "READ_FILE"
    WRITE_FILE = "WRITE_FILE"
    SEND_EMAIL = "SEND_EMAIL"
    EXECUTE_CODE = "EXECUTE_CODE"
    API_CALL = "API_CALL"
    DELETE = "DELETE"
    ADMIN = "ADMIN"
    UNKNOWN = "UNKNOWN"


class AuthorizedScope(BaseModel):
    """Structured authorization scope derived from a user's original request."""

    id: str = Field(default_factory=lambda: f"scope-{uuid.uuid4().hex[:8]}")
    session_id: str = Field(..., description="Session this scope is bound to.")
    agent_id: str = Field(..., description="Agent this scope is bound to.")
    user_prompt: str = Field(..., description="Original user request text.")
    prompt_hash: str = Field(default="", description="SHA-256 hash of user_prompt for integrity.")

    permitted_tools: List[str] = Field(
        default_factory=list,
        description="Explicit list of tool names the agent may call."
    )
    permitted_actions: List[ScopeActionType] = Field(
        default_factory=list,
        description="High-level action types derived from intent."
    )
    permitted_recipients: List[str] = Field(
        default_factory=list,
        description="Authorized recipients (email addresses, user IDs)."
    )
    permitted_resources: List[str] = Field(
        default_factory=list,
        description="Authorized file paths, domains, or resource identifiers."
    )
    data_boundaries: Dict[str, Any] = Field(
        default_factory=dict,
        description="Data access limits (e.g. max rows, restricted topics)."
    )
    intent_keywords: List[str] = Field(
        default_factory=list,
        description="Key intent keywords extracted from the user prompt."
    )
    created_at: str = Field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat()
    )
    expires_at: Optional[str] = Field(
        default=None,
        description="ISO timestamp when this scope expires."
    )
    is_active: bool = Field(default=True)

    def model_post_init(self, __context: Any) -> None:
        if not self.prompt_hash and self.user_prompt:
            self.prompt_hash = hashlib.sha256(self.user_prompt.encode()).hexdigest()

    def safe_dict(self) -> Dict[str, Any]:
        return {
            "id": self.id,
            "session_id": self.session_id,
            "agent_id": self.agent_id,
            "prompt_hash": self.prompt_hash,
            "permitted_tools": self.permitted_tools,
            "permitted_actions": [a.value for a in self.permitted_actions],
            "permitted_recipients": self.permitted_recipients,
            "permitted_resources": self.permitted_resources,
            "data_boundaries": self.data_boundaries,
            "intent_keywords": self.intent_keywords,
            "created_at": self.created_at,
            "expires_at": self.expires_at,
            "is_active": self.is_active,
        }


class IntentVerificationResult(BaseModel):
    """Result of verifying a tool call against the authorized scope."""

    id: str = Field(default_factory=lambda: f"iv-{uuid.uuid4().hex[:8]}")
    scope_id: Optional[str] = Field(default=None)
    agent_id: str = Field(...)
    session_id: str = Field(...)
    tool_name: str = Field(...)
    arguments: Dict[str, Any] = Field(default_factory=dict)

    decision: ScopeDecision = Field(...)
    violation_type: Optional[ScopeViolationType] = Field(default=None)
    confidence: float = Field(default=1.0, ge=0.0, le=1.0)
    reason: str = Field(...)
    matched_scope_elements: Union[Dict[str, Any], List[str]] = Field(default_factory=dict)
    verified_at: str = Field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat()
    )

    def safe_dict(self) -> Dict[str, Any]:
        return {
            "id": self.id,
            "scope_id": self.scope_id,
            "agent_id": self.agent_id,
            "session_id": self.session_id,
            "tool_name": self.tool_name,
            "decision": self.decision.value,
            "violation_type": self.violation_type.value if self.violation_type else None,
            "confidence": self.confidence,
            "reason": self.reason,
            "verified_at": self.verified_at,
        }


class IntentScopeConfig(BaseModel):
    """Configuration for intent-to-action verification behavior."""

    enabled: bool = Field(default=True)
    strict_mode: bool = Field(
        default=False,
        description="Block any tool not explicitly in permitted_tools when True."
    )
    block_on_no_scope: bool = Field(
        default=False,
        description="Block all tool calls when no active scope is registered."
    )
    scope_expiry_seconds: int = Field(
        default=3600,
        description="How many seconds before an authorized scope expires."
    )
    allow_scope_expansion_with_approval: bool = Field(
        default=True,
        description="REQUIRE_APPROVAL (not BLOCK) when scope expansion is detected."
    )
