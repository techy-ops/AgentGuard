"""Data models for Intent-to-Action Verification Engine (Phase 3.3).

Defines authorization scopes, violation categories, verification results,
and anti-tampering schemas to verify that agent tool executions
faithfully align with user intent.
"""

from enum import Enum
from typing import List, Optional, Dict, Any, Set, Union
from datetime import datetime, timezone
import uuid
import hashlib
from pydantic import BaseModel, Field


class ScopeActionType(str, Enum):
    """Categorical action intent parsed from user requests."""
    SEARCH = "search"
    READ = "read"
    SEND = "send"
    EXECUTE = "execute"
    GENERAL = "general"


class ScopeViolationType(str, Enum):
    """Types of authorization scope deviations detected during tool calls."""
    UNAUTHORIZED_TOOL = "unauthorized_tool"
    UNAUTHORIZED_RECIPIENT = "unauthorized_recipient"
    UNAUTHORIZED_RESOURCE = "unauthorized_resource"
    SCOPE_EXPANSION_ATTEMPT = "scope_expansion_attempt"
    EXCESSIVE_PERMISSIONS = "excessive_permissions"
    AMBIGUOUS_SCOPE = "ambiguous_scope"
    MISSING_AUTHORIZATION = "missing_authorization"


class ScopeDecision(str, Enum):
    """Enforcement decision produced by the intent-to-action verification engine."""
    ALLOW = "ALLOW"
    BLOCK = "BLOCK"
    REQUIRE_APPROVAL = "REQUIRE_APPROVAL"


class AuthorizedScope(BaseModel):
    """Immutable, cryptographically verifiable authorization scope extracted from the user's request."""

    id: str = Field(default_factory=lambda: f"scope-{uuid.uuid4().hex[:8]}")
    session_id: str = Field(description="Active session correlation identifier.")
    agent_id: str = Field(default="agentguard-agent", description="Assigned agent identity.")
    user_prompt: str = Field(description="Original verbatim user request.")
    permitted_tools: List[str] = Field(default_factory=list, description="Explicit tools authorized by intent.")
    permitted_actions: List[ScopeActionType] = Field(default_factory=list, description="Permitted action categories.")
    permitted_recipients: List[str] = Field(default_factory=list, description="Target email recipients or domains.")
    permitted_resources: List[str] = Field(default_factory=list, description="Allowed file paths, queries, or targets.")
    data_boundaries: Dict[str, Any] = Field(default_factory=dict, description="Constraints on records, paths, or terms.")
    is_ambiguous: bool = Field(default=False, description="Whether the user request was vague or underspecified.")
    ambiguity_reason: Optional[str] = Field(default=None, description="Explanation if scope is ambiguous.")
    scope_hash: str = Field(default="", description="Anti-tamper SHA-256 fingerprint.")
    created_at: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    metadata: Dict[str, Any] = Field(default_factory=dict)

    def model_post_init(self, __context: Any) -> None:
        """Compute cryptographic anti-tampering fingerprint upon instantiation."""
        if not self.scope_hash:
            canonical = f"{self.session_id}:{self.agent_id}:{self.user_prompt.strip()}:{sorted(self.permitted_tools)}"
            self.scope_hash = hashlib.sha256(canonical.encode("utf-8")).hexdigest()

    def verify_integrity(self) -> bool:
        """Verify that scope fields have not been modified post-creation."""
        canonical = f"{self.session_id}:{self.agent_id}:{self.user_prompt.strip()}:{sorted(self.permitted_tools)}"
        expected = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
        return self.scope_hash == expected

    def safe_dict(self) -> Dict[str, Any]:
        """Return serialized representation safe for audit logs and API responses."""
        return {
            "id": self.id,
            "session_id": self.session_id,
            "agent_id": self.agent_id,
            "user_prompt": self.user_prompt,
            "permitted_tools": self.permitted_tools,
            "permitted_actions": [a.value for a in self.permitted_actions],
            "permitted_recipients": self.permitted_recipients,
            "permitted_resources": self.permitted_resources,
            "data_boundaries": self.data_boundaries,
            "is_ambiguous": self.is_ambiguous,
            "ambiguity_reason": self.ambiguity_reason,
            "scope_hash": self.scope_hash,
            "created_at": self.created_at,
            "metadata": self.metadata,
        }


class IntentVerificationResult(BaseModel):
    """The structured verdict of comparing an intercepted tool call against the authorized scope."""

    id: str = Field(default_factory=lambda: f"ivr-{uuid.uuid4().hex[:8]}")
    call_id: str = Field(description="Interception correlation call identifier.")
    scope_id: Optional[str] = Field(default=None, description="Identifier of the scope checked.")
    session_id: str = Field(description="Session correlation identifier.")
    agent_id: str = Field(description="Agent identity that requested the tool call.")
    tool_name: str = Field(description="Target tool evaluated.")
    decision: ScopeDecision = Field(description="Enforcement decision: ALLOW, BLOCK, REQUIRE_APPROVAL.")
    is_authorized: bool = Field(description="True if tool and arguments fall completely within authorized scope.")
    violation_type: Optional[ScopeViolationType] = Field(default=None, description="Classification of scope breach.")
    reason: str = Field(description="Detailed narrative explaining the authorization decision.")
    matched_scope_elements: Union[Dict[str, Any], List[Any]] = Field(
        default_factory=dict,
        description="Matched scope elements (e.g. tools, recipient matches, resource matches)."
    )
    timestamp: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())

    def safe_dict(self) -> Dict[str, Any]:
        """Return non-sensitive representation for logging and API outputs."""
        return {
            "id": self.id,
            "call_id": self.call_id,
            "scope_id": self.scope_id,
            "session_id": self.session_id,
            "agent_id": self.agent_id,
            "tool_name": self.tool_name,
            "decision": self.decision.value,
            "is_authorized": self.is_authorized,
            "violation_type": self.violation_type.value if self.violation_type else None,
            "reason": self.reason,
            "matched_scope_elements": self.matched_scope_elements,
            "timestamp": self.timestamp,
        }


class IntentScopeConfig(BaseModel):
    """Runtime configuration options for Intent-to-Action Verification."""
    enabled: bool = True
    strict_mode: bool = True
    allow_ambiguous: bool = False
    scope_cache_ttl_seconds: int = 3600
    risk_score_weight: int = 35
