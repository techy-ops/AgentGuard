"""Pydantic schemas for AgentGuard Phase 4.1 Security Monitoring APIs."""

from enum import Enum
from typing import Any, Dict, List, Optional
from pydantic import BaseModel, Field


class SortOrder(str, Enum):
    """Supported sort directions."""
    ASC = "asc"
    DESC = "desc"


class PaginationMetadata(BaseModel):
    """Standard pagination metadata for monitoring collection responses."""
    total: int = Field(ge=0, description="Total matching records before pagination.")
    limit: int = Field(ge=1, le=500, description="Maximum items requested per page.")
    offset: int = Field(ge=0, description="Zero-based offset applied.")
    has_more: bool = Field(description="Whether additional records exist beyond this page.")


class TimeWindow(BaseModel):
    """Echoed time-range bounds applied to a monitoring query."""
    start_time: Optional[str] = Field(default=None, description="Inclusive ISO-8601 UTC start bound.")
    end_time: Optional[str] = Field(default=None, description="Inclusive ISO-8601 UTC end bound.")


class ThreatSummaryMetrics(BaseModel):
    """Aggregated threat detection counts across Phase 2 & 3 detectors."""
    total_threats: int = Field(default=0, ge=0)
    prompt_injections: int = Field(default=0, ge=0)
    suspicious_prompts: int = Field(default=0, ge=0)
    sensitive_data_incidents: int = Field(default=0, ge=0)
    malicious_responses: int = Field(default=0, ge=0)
    intent_violations: int = Field(default=0, ge=0)


class ApprovalSummaryMetrics(BaseModel):
    """Aggregated approval queue lifecycle counts."""
    total: int = Field(default=0, ge=0)
    pending: int = Field(default=0, ge=0)
    approved: int = Field(default=0, ge=0)
    rejected: int = Field(default=0, ge=0)
    executed: int = Field(default=0, ge=0)
    timed_out: int = Field(default=0, ge=0)


class RiskDistributionMetrics(BaseModel):
    """Distribution of risk levels and aggregate risk scores."""
    LOW: int = Field(default=0, ge=0)
    MEDIUM: int = Field(default=0, ge=0)
    HIGH: int = Field(default=0, ge=0)
    CRITICAL: int = Field(default=0, ge=0)
    average_score: Optional[float] = Field(default=None)
    max_score: Optional[int] = Field(default=None)


class ToolUsageStat(BaseModel):
    """Aggregate call count and block count for a single tool."""
    tool_name: str
    total_calls: int = 0
    blocked_calls: int = 0
    approval_required_calls: int = 0


class DashboardSummaryResponse(BaseModel):
    """Executive security dashboard metrics aggregated from live persisted records."""
    total_executions: int = Field(default=0, ge=0)
    allowed_calls: int = Field(default=0, ge=0)
    blocked_calls: int = Field(default=0, ge=0)
    approval_required_calls: int = Field(default=0, ge=0)
    error_calls: int = Field(default=0, ge=0)
    threats: ThreatSummaryMetrics = Field(default_factory=ThreatSummaryMetrics)
    approvals: ApprovalSummaryMetrics = Field(default_factory=ApprovalSummaryMetrics)
    risk_distribution: RiskDistributionMetrics = Field(default_factory=RiskDistributionMetrics)
    active_agents_count: int = Field(default=0, ge=0)
    active_agents: List[str] = Field(default_factory=list)
    top_tools: List[ToolUsageStat] = Field(default_factory=list)
    time_window: TimeWindow = Field(default_factory=TimeWindow)


class AgentActivityItem(BaseModel):
    """Sanitized execution history record for an intercepted agent tool call."""
    call_id: str
    agent_id: str
    session_id: str
    tool_name: str
    arguments: Dict[str, Any] = Field(default_factory=dict)
    timestamp: str
    decision: str
    decision_reason: Optional[str] = None
    execution_status: str
    output_summary: Optional[str] = None
    error_message: Optional[str] = None
    execution_duration_ms: float
    intercepted: bool = True
    risk_score: Optional[int] = None
    risk_level: Optional[str] = None
    risk_explanation: Optional[str] = None
    correlation_id: Optional[str] = None
    trace_id: Optional[str] = None


class AgentActivityResponse(BaseModel):
    """Paginated agent activity and execution history response."""
    items: List[AgentActivityItem] = Field(default_factory=list)
    pagination: PaginationMetadata
    sort_by: str
    sort_order: SortOrder
    time_window: TimeWindow = Field(default_factory=TimeWindow)


class MonitoredAgentSummary(BaseModel):
    """Security posture and activity overview for a single agent."""
    agent_id: str
    total_tool_calls: int = 0
    allowed_calls: int = 0
    blocked_calls: int = 0
    approval_required_calls: int = 0
    pending_approvals: int = 0
    behavioral_baseline_established: bool = False
    behavioral_sample_count: int = 0
    latest_assessment_id: Optional[str] = None
    vulnerability_count: int = 0
    critical_vulnerabilities: int = 0
    top_tools_used: List[str] = Field(default_factory=list)
    last_activity_at: Optional[str] = None


class MonitoredAgentsResponse(BaseModel):
    """List of monitored agents and their security posture summaries."""
    items: List[MonitoredAgentSummary] = Field(default_factory=list)
    pagination: PaginationMetadata


class SecurityEventItem(BaseModel):
    """Normalized security event, alert, or threat finding across detectors."""
    id: str
    source: str = Field(description="prompt_injection, sensitive_data, response_inspection, intent_verification, revalidation")
    event_type: str
    severity: str = Field(description="LOW, MEDIUM, HIGH, CRITICAL")
    is_threat: bool
    agent_id: str
    session_id: Optional[str] = None
    call_id: Optional[str] = None
    tool_name: Optional[str] = None
    summary: str
    details: Dict[str, Any] = Field(default_factory=dict)
    timestamp: str


class SecurityEventsResponse(BaseModel):
    """Paginated unified security events and threat findings response."""
    items: List[SecurityEventItem] = Field(default_factory=list)
    pagination: PaginationMetadata
    sort_by: str
    sort_order: SortOrder
    time_window: TimeWindow = Field(default_factory=TimeWindow)


class RiskDecisionItem(BaseModel):
    """Risk assessment score and decision record."""
    id: str
    call_id: str
    agent_id: str
    session_id: Optional[str] = None
    tool_name: str
    risk_score: int
    risk_level: str
    decision: str
    contributing_factors: List[Dict[str, Any]] = Field(default_factory=list)
    explanation: str
    assessed_at: str


class RiskDecisionsResponse(BaseModel):
    """Paginated risk scores and security decisions response."""
    items: List[RiskDecisionItem] = Field(default_factory=list)
    pagination: PaginationMetadata
    risk_distribution: RiskDistributionMetrics = Field(default_factory=RiskDistributionMetrics)
    sort_by: str
    sort_order: SortOrder
    time_window: TimeWindow = Field(default_factory=TimeWindow)


class ToolCallDecisionCounts(BaseModel):
    """Counts of tool calls grouped by interception decision."""
    ALLOW: int = 0
    BLOCK: int = 0
    REQUIRE_APPROVAL: int = 0
    ERROR: int = 0


class ToolCallsResponse(BaseModel):
    """Paginated tool calls filtered by decision (ALLOW, BLOCK, REQUIRE_APPROVAL)."""
    items: List[AgentActivityItem] = Field(default_factory=list)
    decision_counts: ToolCallDecisionCounts = Field(default_factory=ToolCallDecisionCounts)
    pagination: PaginationMetadata
    sort_by: str
    sort_order: SortOrder
    time_window: TimeWindow = Field(default_factory=TimeWindow)


class ApprovalAuditItem(BaseModel):
    """Sanitized approval status and audit record."""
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
    risk_score: Optional[int] = None
    risk_level: Optional[str] = None
    intent_scope_id: Optional[str] = None
    intent_violation_type: Optional[str] = None
    expires_at: Optional[str] = None
    revalidated_at: Optional[str] = None
    revalidation_result: Optional[str] = None


class ApprovalAuditDetail(ApprovalAuditItem):
    """Full sanitized approval audit detail including risk factors and revalidation history."""
    risk_factors: List[Dict[str, Any]] = Field(default_factory=list)
    behavioral_anomaly_score: Optional[int] = None
    red_team_findings: List[Dict[str, Any]] = Field(default_factory=list)
    enriched_reason: Optional[str] = None
    revalidation_history: List[Dict[str, Any]] = Field(default_factory=list)


class ApprovalsAuditResponse(BaseModel):
    """Paginated approval status and audit records response."""
    items: List[ApprovalAuditItem] = Field(default_factory=list)
    status_counts: ApprovalSummaryMetrics = Field(default_factory=ApprovalSummaryMetrics)
    pagination: PaginationMetadata
    sort_by: str
    sort_order: SortOrder
    time_window: TimeWindow = Field(default_factory=TimeWindow)
