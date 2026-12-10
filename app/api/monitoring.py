"""Phase 4.1 Security Monitoring REST APIs for AgentGuard.

Exposes developer-friendly, paginated, filterable, and sanitized monitoring endpoints:
- GET /agent/monitoring/summary
- GET /agent/monitoring/activity
- GET /agent/monitoring/agents
- GET /agent/monitoring/events
- GET /agent/monitoring/risk-decisions
- GET /agent/monitoring/tool-calls
- GET /agent/monitoring/approvals
- GET /agent/monitoring/approvals/{approval_id}
"""

import hmac
from typing import Optional
from fastapi import APIRouter, Depends, Header, HTTPException, Query, status

from app.config import settings
from app.monitoring.models import (
    AgentActivityResponse,
    ApprovalAuditDetail,
    ApprovalsAuditResponse,
    DashboardSummaryResponse,
    MonitoredAgentsResponse,
    RiskDecisionsResponse,
    SecurityEventsResponse,
    SortOrder,
    ToolCallsResponse,
)
from app.monitoring.service import monitoring_service
from app.telemetry import telemetry


def verify_monitoring_access(
    x_api_key: Optional[str] = Header(default=None, alias="X-API-Key"),
    authorization: Optional[str] = Header(default=None, alias="Authorization"),
) -> None:
    """Verify monitoring API availability and optional API-key authentication."""
    if not getattr(settings, "monitoring_api_enabled", True):
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Security Monitoring APIs are disabled by configuration.",
        )

    configured_key = getattr(settings, "monitoring_api_key", None)
    if not configured_key or not configured_key.strip():
        return

    expected = configured_key.strip()
    candidate = None
    if x_api_key:
        candidate = x_api_key.strip()
    elif authorization:
        parts = authorization.strip().split(" ", 1)
        if len(parts) == 2 and parts[0].lower() == "bearer":
            candidate = parts[1].strip()

    if not candidate:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication required to access monitoring endpoints.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    if not hmac.compare_digest(candidate, expected):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Invalid credentials for monitoring endpoints.",
        )


monitoring_router = APIRouter(
    prefix="/agent/monitoring",
    tags=["Phase 4.1 – Security Monitoring"],
    dependencies=[Depends(verify_monitoring_access)],
)


def _handle_query(fn, *args, **kwargs):
    """Execute monitoring query and translate validation errors into HTTP 422."""
    try:
        return fn(*args, **kwargs)
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail=str(exc),
        ) from exc


@monitoring_router.get(
    "/summary",
    response_model=DashboardSummaryResponse,
    summary="Get Security Dashboard Summary Metrics",
    description=(
        "Aggregate live execution counts, threat breakdowns, approval queue status, "
        "risk distribution, active agents, and top tools."
    ),
)
async def get_monitoring_summary(
    agent_id: Optional[str] = Query(default=None, description="Filter metrics by agent ID"),
    session_id: Optional[str] = Query(default=None, description="Filter metrics by session ID"),
    start_time: Optional[str] = Query(default=None, description="Inclusive ISO-8601 UTC start timestamp"),
    end_time: Optional[str] = Query(default=None, description="Inclusive ISO-8601 UTC end timestamp"),
):
    return _handle_query(
        monitoring_service.get_dashboard_summary,
        agent_id=agent_id,
        session_id=session_id,
        start_time=start_time,
        end_time=end_time,
    )


@monitoring_router.get(
    "/activity",
    response_model=AgentActivityResponse,
    summary="List Agent Activity and Execution History",
    description=(
        "Retrieve sanitized intercepted tool execution history with filtering, "
        "sorting, time-range bounds, and pagination."
    ),
)
async def get_agent_activity(
    agent_id: Optional[str] = Query(default=None, description="Filter by agent ID"),
    session_id: Optional[str] = Query(default=None, description="Filter by session ID"),
    tool_name: Optional[str] = Query(default=None, description="Filter by tool name"),
    decision: Optional[str] = Query(default=None, description="ALLOW, BLOCK, REQUIRE_APPROVAL, ERROR"),
    execution_status: Optional[str] = Query(default=None, description="SUCCESS, BLOCKED, PENDING_APPROVAL, FAILED, ERROR"),
    risk_level: Optional[str] = Query(default=None, description="LOW, MEDIUM, HIGH, CRITICAL"),
    min_risk_score: Optional[int] = Query(default=None, ge=0, le=100, description="Minimum risk score"),
    start_time: Optional[str] = Query(default=None, description="Inclusive ISO-8601 UTC start timestamp"),
    end_time: Optional[str] = Query(default=None, description="Inclusive ISO-8601 UTC end timestamp"),
    sort_by: str = Query(default="timestamp", description="Sort field: timestamp, risk_score, execution_duration_ms, tool_name, agent_id, decision"),
    sort_order: SortOrder = Query(default=SortOrder.DESC, description="Sort direction: asc or desc"),
    limit: int = Query(default=50, ge=1, le=500, description="Maximum items to return"),
    offset: int = Query(default=0, ge=0, description="Pagination offset"),
):
    return _handle_query(
        monitoring_service.get_activity,
        agent_id=agent_id,
        session_id=session_id,
        tool_name=tool_name,
        decision=decision,
        execution_status=execution_status,
        risk_level=risk_level,
        min_risk_score=min_risk_score,
        start_time=start_time,
        end_time=end_time,
        sort_by=sort_by,
        sort_order=sort_order,
        limit=limit,
        offset=offset,
    )


@monitoring_router.get(
    "/agents",
    response_model=MonitoredAgentsResponse,
    summary="List Monitored Agents and Security Posture",
    description=(
        "Retrieve per-agent execution stats, pending approvals, Behavioral DNA status, "
        "and latest Red-Team vulnerability posture."
    ),
)
async def get_monitored_agents(
    agent_id: Optional[str] = Query(default=None, description="Optional specific agent ID filter"),
    limit: int = Query(default=50, ge=1, le=500, description="Maximum items to return"),
    offset: int = Query(default=0, ge=0, description="Pagination offset"),
):
    return _handle_query(
        monitoring_service.get_monitored_agents,
        agent_id=agent_id,
        limit=limit,
        offset=offset,
    )


@monitoring_router.get(
    "/events",
    response_model=SecurityEventsResponse,
    summary="List Security Events, Alerts, and Threat Findings",
    description=(
        "Unified sanitized feed of security alerts across prompt injection, sensitive data, "
        "tool response inspection, intent verification, and pre-execution revalidation."
    ),
)
async def get_security_events(
    source: Optional[str] = Query(
        default=None,
        description="prompt_injection, sensitive_data, response_inspection, intent_verification, revalidation",
    ),
    severity: Optional[str] = Query(default=None, description="LOW, MEDIUM, HIGH, CRITICAL"),
    agent_id: Optional[str] = Query(default=None, description="Filter by agent ID"),
    session_id: Optional[str] = Query(default=None, description="Filter by session ID"),
    tool_name: Optional[str] = Query(default=None, description="Filter by tool name"),
    threat_only: bool = Query(default=False, description="Only return confirmed threat events"),
    start_time: Optional[str] = Query(default=None, description="Inclusive ISO-8601 UTC start timestamp"),
    end_time: Optional[str] = Query(default=None, description="Inclusive ISO-8601 UTC end timestamp"),
    sort_by: str = Query(default="timestamp", description="Sort field: timestamp, severity, source"),
    sort_order: SortOrder = Query(default=SortOrder.DESC, description="Sort direction: asc or desc"),
    limit: int = Query(default=50, ge=1, le=500, description="Maximum items to return"),
    offset: int = Query(default=0, ge=0, description="Pagination offset"),
):
    return _handle_query(
        monitoring_service.get_security_events,
        source=source,
        severity=severity,
        agent_id=agent_id,
        session_id=session_id,
        tool_name=tool_name,
        threat_only=threat_only,
        start_time=start_time,
        end_time=end_time,
        sort_by=sort_by,
        sort_order=sort_order,
        limit=limit,
        offset=offset,
    )


@monitoring_router.get(
    "/risk-decisions",
    response_model=RiskDecisionsResponse,
    summary="List Risk Scores and Security Decisions",
    description=(
        "Query contextual risk assessments with score ranges, risk level filters, "
        "decision filters, risk distribution summary, sorting, and pagination."
    ),
)
async def get_risk_decisions(
    agent_id: Optional[str] = Query(default=None, description="Filter by agent ID"),
    session_id: Optional[str] = Query(default=None, description="Filter by session ID"),
    tool_name: Optional[str] = Query(default=None, description="Filter by tool name"),
    risk_level: Optional[str] = Query(default=None, description="LOW, MEDIUM, HIGH, CRITICAL"),
    decision: Optional[str] = Query(default=None, description="ALLOW, BLOCK, REQUIRE_APPROVAL"),
    min_score: Optional[int] = Query(default=None, ge=0, le=100, description="Minimum risk score"),
    max_score: Optional[int] = Query(default=None, ge=0, le=100, description="Maximum risk score"),
    start_time: Optional[str] = Query(default=None, description="Inclusive ISO-8601 UTC start timestamp"),
    end_time: Optional[str] = Query(default=None, description="Inclusive ISO-8601 UTC end timestamp"),
    sort_by: str = Query(default="assessed_at", description="Sort field: assessed_at, risk_score, risk_level, tool_name"),
    sort_order: SortOrder = Query(default=SortOrder.DESC, description="Sort direction: asc or desc"),
    limit: int = Query(default=50, ge=1, le=500, description="Maximum items to return"),
    offset: int = Query(default=0, ge=0, description="Pagination offset"),
):
    return _handle_query(
        monitoring_service.get_risk_decisions,
        agent_id=agent_id,
        session_id=session_id,
        tool_name=tool_name,
        risk_level=risk_level,
        decision=decision,
        min_score=min_score,
        max_score=max_score,
        start_time=start_time,
        end_time=end_time,
        sort_by=sort_by,
        sort_order=sort_order,
        limit=limit,
        offset=offset,
    )


@monitoring_router.get(
    "/tool-calls",
    response_model=ToolCallsResponse,
    summary="List Blocked, Allowed, and Approval-Required Tool Calls",
    description=(
        "Query intercepted tool calls grouped and filterable by enforcement decision "
        "(ALLOW, BLOCK, REQUIRE_APPROVAL) with sanitized arguments."
    ),
)
async def get_monitored_tool_calls(
    decision: Optional[str] = Query(default=None, description="ALLOW, BLOCK, REQUIRE_APPROVAL, ERROR"),
    agent_id: Optional[str] = Query(default=None, description="Filter by agent ID"),
    session_id: Optional[str] = Query(default=None, description="Filter by session ID"),
    tool_name: Optional[str] = Query(default=None, description="Filter by tool name"),
    start_time: Optional[str] = Query(default=None, description="Inclusive ISO-8601 UTC start timestamp"),
    end_time: Optional[str] = Query(default=None, description="Inclusive ISO-8601 UTC end timestamp"),
    sort_by: str = Query(default="timestamp", description="Sort field: timestamp, risk_score, execution_duration_ms, tool_name, decision"),
    sort_order: SortOrder = Query(default=SortOrder.DESC, description="Sort direction: asc or desc"),
    limit: int = Query(default=50, ge=1, le=500, description="Maximum items to return"),
    offset: int = Query(default=0, ge=0, description="Pagination offset"),
):
    return _handle_query(
        monitoring_service.get_tool_calls,
        decision=decision,
        agent_id=agent_id,
        session_id=session_id,
        tool_name=tool_name,
        start_time=start_time,
        end_time=end_time,
        sort_by=sort_by,
        sort_order=sort_order,
        limit=limit,
        offset=offset,
    )


@monitoring_router.get(
    "/approvals",
    response_model=ApprovalsAuditResponse,
    summary="List Approval Status and Audit Records",
    description=(
        "Retrieve sanitized approval lifecycle records enriched with risk and intent context "
        "(sensitive tokens are stripped)."
    ),
)
async def get_approvals_audit(
    approval_status: Optional[str] = Query(
        default=None,
        alias="status",
        description="PENDING, APPROVED, REJECTED, EXECUTED, TIMED_OUT",
    ),
    agent_id: Optional[str] = Query(default=None, description="Filter by agent ID"),
    session_id: Optional[str] = Query(default=None, description="Filter by session ID"),
    tool_name: Optional[str] = Query(default=None, description="Filter by tool name"),
    start_time: Optional[str] = Query(default=None, description="Inclusive ISO-8601 UTC start timestamp"),
    end_time: Optional[str] = Query(default=None, description="Inclusive ISO-8601 UTC end timestamp"),
    sort_by: str = Query(default="requested_at", description="Sort field: requested_at, reviewed_at, executed_at, status, risk_score"),
    sort_order: SortOrder = Query(default=SortOrder.DESC, description="Sort direction: asc or desc"),
    limit: int = Query(default=50, ge=1, le=500, description="Maximum items to return"),
    offset: int = Query(default=0, ge=0, description="Pagination offset"),
):
    return _handle_query(
        monitoring_service.get_approvals_audit,
        approval_status=approval_status,
        agent_id=agent_id,
        session_id=session_id,
        tool_name=tool_name,
        start_time=start_time,
        end_time=end_time,
        sort_by=sort_by,
        sort_order=sort_order,
        limit=limit,
        offset=offset,
    )


@monitoring_router.get(
    "/approvals/{approval_id}",
    response_model=ApprovalAuditDetail,
    summary="Get Detailed Approval Audit Record",
    description="Retrieve full sanitized audit record, risk factors, and revalidation history for an approval.",
)
async def get_approval_audit_detail(approval_id: str):
    detail = monitoring_service.get_approval_audit_detail(approval_id)
    if not detail:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Approval audit record '{approval_id}' not found.",
        )
    return detail


@monitoring_router.get(
    "/telemetry",
    summary="Get OpenTelemetry Metrics Summary",
    description="Retrieve aggregated runtime OpenTelemetry execution counts, latencies, and risk signal metrics.",
)
async def get_telemetry_summary():
    return telemetry.get_metrics_summary()


@monitoring_router.get(
    "/traces",
    summary="List Recent Sanitized OpenTelemetry Spans",
    description="Retrieve recent in-memory OpenTelemetry spans filtered by correlation_id, session_id, or trace_id (secrets stripped).",
)
async def get_telemetry_traces(
    correlation_id: Optional[str] = Query(default=None, description="Filter by correlation ID"),
    session_id: Optional[str] = Query(default=None, description="Filter by session ID"),
    trace_id: Optional[str] = Query(default=None, description="Filter by 32-char OTel trace ID"),
    limit: int = Query(default=50, ge=1, le=500, description="Maximum spans to return"),
):
    spans = telemetry.get_finished_spans(
        limit=limit,
        correlation_id=correlation_id,
        session_id=session_id,
        trace_id=trace_id,
    )
    return {"items": spans, "total": len(spans)}
