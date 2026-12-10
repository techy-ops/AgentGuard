"""Data models for AgentGuard Security Interception Layer."""

from enum import Enum
from typing import Dict, Any, Optional
from datetime import datetime, timezone
from pydantic import BaseModel, Field


class InterceptionStatus(str, Enum):
    """Possible outcomes of security interception evaluation."""
    ALLOW = "ALLOW"
    BLOCK = "BLOCK"
    REQUIRE_APPROVAL = "REQUIRE_APPROVAL"
    ERROR = "ERROR"


class ToolCallContext(BaseModel):
    """Metadata and execution context captured for every intercepted tool call."""

    call_id: str = Field(description="Unique identifier for this tool call event.")
    agent_id: str = Field(default="agentguard-agent", description="Identifier of the calling agent.")
    session_id: str = Field(description="Active session or trace identifier.")
    tool_name: str = Field(description="Name of the MCP tool requested.")
    arguments: Dict[str, Any] = Field(default_factory=dict, description="Arguments provided to the tool.")
    timestamp: str = Field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat(),
        description="ISO 8601 UTC timestamp of the tool call capture."
    )
    security_context: Optional[Dict[str, Any]] = Field(
        default=None,
        description="Caller identity and security metadata passed from upstream."
    )
    correlation_id: Optional[str] = Field(
        default=None,
        description="End-to-end correlation ID linking HTTP requests, traces, and audit logs."
    )
    trace_id: Optional[str] = Field(
        default=None,
        description="OpenTelemetry 32-char hex trace ID for distributed tracing correlation."
    )


class InterceptionDecision(BaseModel):
    """Security decision produced by the interception layer."""

    status: InterceptionStatus = Field(description="Whether the tool call is permitted or blocked.")
    reason: Optional[str] = Field(default=None, description="Explanation for policy decision if blocked or modified.")
    modified_arguments: Optional[Dict[str, Any]] = Field(
        default=None,
        description="Sanitized or redacted arguments to execute, if altered by policy."
    )


class AuditLogRecord(BaseModel):
    """Structured audit trail item recording request, interception decision, and execution result."""

    call_id: str
    agent_id: str
    session_id: str
    tool_name: str
    arguments: Dict[str, Any]
    timestamp: str
    decision: InterceptionStatus
    decision_reason: Optional[str] = None
    execution_status: str  # "SUCCESS", "FAILED", "BLOCKED", "ERROR"
    output_summary: Optional[str] = None
    error_message: Optional[str] = None
    execution_duration_ms: float
    intercepted: bool = True
    risk_score: Optional[int] = Field(default=None, description="Calculated contextual risk score (0-100).")
    risk_level: Optional[str] = Field(default=None, description="Categorical risk level: LOW, MEDIUM, HIGH, CRITICAL.")
    risk_explanation: Optional[str] = Field(default=None, description="Summary explanation of the risk assessment.")
    correlation_id: Optional[str] = Field(default=None, description="Correlated request/session correlation ID.")
    trace_id: Optional[str] = Field(default=None, description="Correlated OpenTelemetry trace ID.")
