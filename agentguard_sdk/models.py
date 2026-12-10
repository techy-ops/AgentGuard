"""Typed Pydantic response models for the AgentGuard Python SDK."""

from typing import Any, Dict, List, Optional
from pydantic import BaseModel, Field


class ToolExecutionResult(BaseModel):
    tool_name: str
    tool_call_id: Optional[str] = None
    output: str


class AgentRunResult(BaseModel):
    status: str
    agent_id: str
    session_id: str
    prompt: str
    response: str
    tools_executed: List[ToolExecutionResult] = Field(default_factory=list)
    total_messages: int = 0
    execution_time_ms: float = 0.0
    correlation_id: Optional[str] = None
    trace_id: Optional[str] = None


class ApprovalRecord(BaseModel):
    id: str
    call_id: str
    agent_id: str
    session_id: str
    tool_name: str
    arguments: Dict[str, Any] = Field(default_factory=dict)
    status: str
    reason: str
    requested_at: str
    reviewed_at: Optional[str] = None
    reviewer_id: Optional[str] = None
    review_comment: Optional[str] = None
    executed_at: Optional[str] = None
    execution_result: Optional[str] = None
    timeout_seconds: int = 300


class PolicyRuleModel(BaseModel):
    id: str
    agent_id: str
    tool_name: str
    decision: str
    reason: str
    description: Optional[str] = None
    created_at: str


class TelemetrySummaryModel(BaseModel):
    enabled: bool
    exporter: str
    sessions_total: int = 0
    tool_calls_total: int = 0
    blocked_calls_total: int = 0
    errors_total: int = 0
    decisions: Dict[str, int] = Field(default_factory=dict)
    approvals: Dict[str, int] = Field(default_factory=dict)
    risk_levels: Dict[str, int] = Field(default_factory=dict)
    avg_tool_latency_ms: Optional[float] = None
    max_tool_latency_ms: Optional[float] = None
    avg_risk_score: Optional[float] = None
    captured_spans_count: int = 0


class TraceSpanModel(BaseModel):
    name: str
    trace_id: Optional[str] = None
    span_id: Optional[str] = None
    parent_span_id: Optional[str] = None
    status: str
    duration_ms: float
    attributes: Dict[str, Any] = Field(default_factory=dict)
