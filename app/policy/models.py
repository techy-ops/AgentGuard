"""Data models for AgentGuard Policy & Decision Engine."""

from enum import Enum
from typing import Dict, Any, Optional, List
from datetime import datetime, timezone
import uuid
from pydantic import BaseModel, Field


class PolicyDecisionType(str, Enum):
    """The three fundamental decisions rendered by the policy engine."""
    ALLOW = "ALLOW"
    BLOCK = "BLOCK"
    REQUIRE_APPROVAL = "REQUIRE_APPROVAL"


class ApprovalStatus(str, Enum):
    """Lifecycle status of a human approval request."""
    PENDING = "PENDING"
    APPROVED = "APPROVED"
    REJECTED = "REJECTED"
    EXECUTED = "EXECUTED"
    TIMED_OUT = "TIMED_OUT"


class PolicyRule(BaseModel):
    """A configured policy rule mapping agent and tool to a security decision."""

    id: str = Field(default_factory=lambda: f"pol-{uuid.uuid4().hex[:8]}")
    agent_id: str = Field(default="*", description="Agent ID to which this rule applies ('*' for all agents).")
    tool_name: str = Field(..., description="Tool name to govern ('*' for all tools).")
    decision: PolicyDecisionType = Field(..., description="The decision: ALLOW, BLOCK, or REQUIRE_APPROVAL.")
    reason: str = Field(..., description="Justification explaining the policy decision.")
    description: Optional[str] = Field(default=None, description="Human-readable description of this rule.")
    created_at: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())


class ArgumentRule(BaseModel):
    """A deterministic validation rule for a tool argument."""

    id: str = Field(default_factory=lambda: f"argrule-{uuid.uuid4().hex[:8]}")
    tool_name: str = Field(..., description="Tool name governed by this argument rule.")
    argument_name: str = Field(..., description="Argument field being validated.")
    rule_type: str = Field(
        ...,
        description="Validation type: path_safety, email_domain, not_empty, max_length, range, regex"
    )
    rule_config: Dict[str, Any] = Field(
        default_factory=dict,
        description="Configuration parameters for the validation rule."
    )
    description: Optional[str] = Field(default=None)
    created_at: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())


class ApprovalRequest(BaseModel):
    """Record of an intercepted sensitive action paused awaiting human authorization."""

    id: str = Field(default_factory=lambda: f"appr-{uuid.uuid4().hex[:8]}")
    call_id: str = Field(..., description="Correlation ID of the intercepted tool call.")
    agent_id: str = Field(..., description="The agent that attempted to execute the action.")
    session_id: str = Field(..., description="Session identifier.")
    tool_name: str = Field(..., description="Sensitive tool requiring approval.")
    arguments: Dict[str, Any] = Field(default_factory=dict, description="Captured arguments.")
    status: ApprovalStatus = Field(default=ApprovalStatus.PENDING)
    reason: str = Field(..., description="Reason why approval was mandated.")
    requested_at: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    reviewed_at: Optional[str] = None
    reviewer_id: Optional[str] = None
    review_comment: Optional[str] = None
    executed_at: Optional[str] = None
    execution_result: Optional[str] = None
    timeout_seconds: int = Field(default=300, description="Duration in seconds before approval expires.")


class ApprovalReviewRequest(BaseModel):
    """Payload submitted by a human reviewer to decide an approval request."""

    decision: str = Field(..., description="Action: 'APPROVE' or 'REJECT'")
    reviewer_id: str = Field(..., description="ID of the human operator (must not match the agent ID)")
    comment: Optional[str] = Field(default=None, description="Operator review notes")


class ResumeAgentRequest(BaseModel):
    """Payload for resuming agent execution after human approval review."""

    approval_id: str = Field(..., description="ID of the reviewed approval request")
    session_id: Optional[str] = Field(default=None, description="Session ID matching the approval")
    comment: Optional[str] = Field(default=None, description="Operator review notes")


class PolicyCreateRequest(BaseModel):
    """Payload for creating a new policy rule via API."""

    agent_id: str = Field(default="*", description="Agent ID ('*' for wildcard)")
    tool_name: str = Field(..., description="Tool name")
    decision: PolicyDecisionType = Field(..., description="Decision: ALLOW, BLOCK, or REQUIRE_APPROVAL")
    reason: str = Field(..., description="Reason for the policy rule")
    description: Optional[str] = None
