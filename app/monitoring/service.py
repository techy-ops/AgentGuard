"""Security Monitoring service for AgentGuard (Phase 4.1).

Aggregates, filters, sorts, paginates, and sanitizes live security telemetry
from Phase 1-3 repositories and subsystems without exposing raw secrets.
"""

import json
import logging
from collections import Counter
from datetime import datetime, timezone
from typing import Any, Callable, Dict, List, Optional, Tuple

from app.monitoring.models import (
    AgentActivityItem,
    AgentActivityResponse,
    ApprovalAuditDetail,
    ApprovalAuditItem,
    ApprovalSummaryMetrics,
    ApprovalsAuditResponse,
    DashboardSummaryResponse,
    MonitoredAgentSummary,
    MonitoredAgentsResponse,
    PaginationMetadata,
    RiskDecisionItem,
    RiskDecisionsResponse,
    RiskDistributionMetrics,
    SecurityEventItem,
    SecurityEventsResponse,
    SortOrder,
    ThreatSummaryMetrics,
    TimeWindow,
    ToolCallDecisionCounts,
    ToolCallsResponse,
    ToolUsageStat,
)
from app.policy.repository import get_repository
from app.sensitive_detector.detector import sensitive_detector

logger = logging.getLogger("agentguard.monitoring.service")

VALID_DECISIONS = frozenset({"ALLOW", "BLOCK", "REQUIRE_APPROVAL", "ERROR"})
VALID_RISK_LEVELS = frozenset({"LOW", "MEDIUM", "HIGH", "CRITICAL"})
VALID_SEVERITIES = frozenset({"LOW", "MEDIUM", "HIGH", "CRITICAL"})
VALID_APPROVAL_STATUSES = frozenset({"PENDING", "APPROVED", "REJECTED", "EXECUTED", "TIMED_OUT"})
VALID_EVENT_SOURCES = frozenset({
    "prompt_injection",
    "sensitive_data",
    "response_inspection",
    "intent_verification",
    "revalidation",
})

SEVERITY_RANK = {"LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}
RISK_RANK = {"LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}


def _parse_iso_utc(raw: str, field_name: str) -> datetime:
    """Parse an ISO-8601 timestamp string and normalize it to UTC."""
    if not raw or not isinstance(raw, str):
        raise ValueError(f"Invalid {field_name}: must be a non-empty ISO-8601 timestamp.")
    normalized = raw.strip()
    if normalized.endswith("Z"):
        normalized = normalized[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(normalized)
    except ValueError as exc:
        raise ValueError(
            f"Invalid ISO-8601 timestamp for '{field_name}': '{raw}'."
        ) from exc
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _validate_time_window(
    start_time: Optional[str],
    end_time: Optional[str],
) -> Tuple[Optional[datetime], Optional[datetime], TimeWindow]:
    """Validate optional start_time/end_time bounds and return parsed UTC datetimes."""
    start_dt = _parse_iso_utc(start_time, "start_time") if start_time else None
    end_dt = _parse_iso_utc(end_time, "end_time") if end_time else None
    if start_dt and end_dt and start_dt > end_dt:
        raise ValueError("'start_time' must be earlier than or equal to 'end_time'.")
    return start_dt, end_dt, TimeWindow(start_time=start_time, end_time=end_time)


def _in_time_window(
    ts_str: Optional[str],
    start_dt: Optional[datetime],
    end_dt: Optional[datetime],
) -> bool:
    """Return True if timestamp falls within [start_dt, end_dt]."""
    if not start_dt and not end_dt:
        return True
    if not ts_str:
        return False
    try:
        dt = _parse_iso_utc(ts_str, "timestamp")
    except ValueError:
        return False
    if start_dt and dt < start_dt:
        return False
    if end_dt and dt > end_dt:
        return False
    return True


def _mask_text_safe(value: Optional[str]) -> Optional[str]:
    """Redact sensitive data from optional strings."""
    if value is None:
        return None
    if not value:
        return value
    return sensitive_detector.mask_text(value)


def _mask_dict_safe(data: Any) -> Dict[str, Any]:
    """Redact sensitive data from argument dictionaries."""
    if not isinstance(data, dict):
        return {}
    return sensitive_detector.mask_arguments(data)


def _parse_json_dict(raw: Any) -> Dict[str, Any]:
    if isinstance(raw, dict):
        return raw
    if isinstance(raw, str) and raw:
        try:
            parsed = json.loads(raw)
            return parsed if isinstance(parsed, dict) else {}
        except Exception:
            return {}
    return {}


def _parse_json_list(raw: Any) -> List[Any]:
    if isinstance(raw, list):
        return raw
    if isinstance(raw, str) and raw:
        try:
            parsed = json.loads(raw)
            return parsed if isinstance(parsed, list) else []
        except Exception:
            return []
    return []


def _paginate(
    items: List[Any],
    limit: int,
    offset: int,
) -> Tuple[List[Any], PaginationMetadata]:
    """Slice list and construct PaginationMetadata."""
    total = len(items)
    sliced = items[offset: offset + limit]
    return sliced, PaginationMetadata(
        total=total,
        limit=limit,
        offset=offset,
        has_more=(offset + len(sliced)) < total,
    )


def _compute_risk_distribution(rows: List[Dict[str, Any]]) -> RiskDistributionMetrics:
    """Compute risk level counts and aggregate score stats from risk rows."""
    counts = Counter()
    scores: List[int] = []
    for row in rows:
        lvl = (row.get("risk_level") or "").upper()
        if lvl in VALID_RISK_LEVELS:
            counts[lvl] += 1
        score = row.get("risk_score")
        if isinstance(score, (int, float)):
            scores.append(int(score))

    avg_score = round(sum(scores) / len(scores), 2) if scores else None
    max_score = max(scores) if scores else None
    return RiskDistributionMetrics(
        LOW=counts["LOW"],
        MEDIUM=counts["MEDIUM"],
        HIGH=counts["HIGH"],
        CRITICAL=counts["CRITICAL"],
        average_score=avg_score,
        max_score=max_score,
    )


def _audit_row_to_activity(row: Dict[str, Any]) -> AgentActivityItem:
    """Convert raw SQLite audit_logs row into sanitized AgentActivityItem."""
    args_dict = _mask_dict_safe(_parse_json_dict(row.get("arguments_json")))
    return AgentActivityItem(
        call_id=row["call_id"],
        agent_id=row["agent_id"],
        session_id=row["session_id"],
        tool_name=row["tool_name"],
        arguments=args_dict,
        timestamp=row["timestamp"],
        decision=row["decision"],
        decision_reason=_mask_text_safe(row.get("decision_reason")),
        execution_status=row["execution_status"],
        output_summary=_mask_text_safe(row.get("output_summary")),
        error_message=_mask_text_safe(row.get("error_message")),
        execution_duration_ms=float(row.get("execution_duration_ms") or 0.0),
        intercepted=bool(row.get("intercepted", 1)),
        risk_score=row.get("risk_score"),
        risk_level=row.get("risk_level"),
        risk_explanation=_mask_text_safe(row.get("risk_explanation")),
        correlation_id=row.get("correlation_id"),
        trace_id=row.get("trace_id"),
    )


class SecurityMonitoringService:
    """Unified read/aggregation service for AgentGuard security monitoring APIs."""

    def get_dashboard_summary(
        self,
        agent_id: Optional[str] = None,
        session_id: Optional[str] = None,
        start_time: Optional[str] = None,
        end_time: Optional[str] = None,
    ) -> DashboardSummaryResponse:
        """Compute live dashboard metrics across execution, threat, approval, and risk tables."""
        start_dt, end_dt, window = _validate_time_window(start_time, end_time)
        repo = get_repository()
        base_filters = {"agent_id": agent_id, "session_id": session_id}

        # 1. Execution stats from audit_logs
        audit_rows = [
            r for r in repo.query_monitoring_rows("audit_logs", eq_filters=base_filters)
            if _in_time_window(r.get("timestamp"), start_dt, end_dt)
        ]
        decision_counts = Counter(r.get("decision") for r in audit_rows)

        tool_stats_map: Dict[str, Dict[str, int]] = {}
        active_agents_set = set()
        for r in audit_rows:
            aid = r.get("agent_id")
            if aid:
                active_agents_set.add(aid)
            tname = r.get("tool_name") or "unknown"
            entry = tool_stats_map.setdefault(
                tname,
                {"total_calls": 0, "blocked_calls": 0, "approval_required_calls": 0},
            )
            entry["total_calls"] += 1
            if r.get("decision") == "BLOCK":
                entry["blocked_calls"] += 1
            elif r.get("decision") == "REQUIRE_APPROVAL":
                entry["approval_required_calls"] += 1

        top_tools = [
            ToolUsageStat(tool_name=tname, **stats)
            for tname, stats in sorted(
                tool_stats_map.items(),
                key=lambda kv: (-kv[1]["total_calls"], kv[0]),
            )[:10]
        ]

        # 2. Threat metrics across Phase 2 & 3 logs
        prompt_rows = [
            r for r in repo.query_monitoring_rows("prompt_security_logs", eq_filters=base_filters)
            if _in_time_window(r.get("timestamp"), start_dt, end_dt)
        ]
        prompt_injections = sum(1 for r in prompt_rows if r.get("threat_detected"))
        suspicious_prompts = sum(1 for r in prompt_rows if r.get("is_suspicious") and not r.get("threat_detected"))

        sensitive_rows = [
            r for r in repo.query_monitoring_rows("sensitive_data_logs", eq_filters=base_filters)
            if _in_time_window(r.get("timestamp"), start_dt, end_dt)
        ]
        sensitive_count = len(sensitive_rows)

        response_rows = [
            r for r in repo.query_monitoring_rows("tool_response_security_logs", eq_filters=base_filters)
            if _in_time_window(r.get("timestamp"), start_dt, end_dt)
        ]
        malicious_responses = sum(1 for r in response_rows if r.get("is_threat"))

        intent_rows = [
            r for r in repo.query_monitoring_rows("intent_verification_logs", eq_filters=base_filters)
            if _in_time_window(r.get("timestamp"), start_dt, end_dt)
        ]
        intent_violations = sum(
            1 for r in intent_rows
            if r.get("decision") in ("BLOCK", "REQUIRE_APPROVAL") or r.get("violation_type")
        )

        total_threats = prompt_injections + sensitive_count + malicious_responses + intent_violations

        # 3. Approval stats
        approval_rows = [
            r for r in repo.query_monitoring_rows("approvals", eq_filters=base_filters)
            if _in_time_window(r.get("requested_at"), start_dt, end_dt)
        ]
        appr_counts = Counter((r.get("status") or "").upper() for r in approval_rows)

        # 4. Risk distribution
        risk_rows = [
            r for r in repo.query_monitoring_rows("contextual_risk_assessments", eq_filters=base_filters)
            if _in_time_window(r.get("timestamp"), start_dt, end_dt)
        ]
        risk_dist = _compute_risk_distribution(risk_rows)

        sorted_agents = sorted(active_agents_set)
        return DashboardSummaryResponse(
            total_executions=len(audit_rows),
            allowed_calls=decision_counts.get("ALLOW", 0),
            blocked_calls=decision_counts.get("BLOCK", 0),
            approval_required_calls=decision_counts.get("REQUIRE_APPROVAL", 0),
            error_calls=decision_counts.get("ERROR", 0),
            threats=ThreatSummaryMetrics(
                total_threats=total_threats,
                prompt_injections=prompt_injections,
                suspicious_prompts=suspicious_prompts,
                sensitive_data_incidents=sensitive_count,
                malicious_responses=malicious_responses,
                intent_violations=intent_violations,
            ),
            approvals=ApprovalSummaryMetrics(
                total=len(approval_rows),
                pending=appr_counts.get("PENDING", 0),
                approved=appr_counts.get("APPROVED", 0),
                rejected=appr_counts.get("REJECTED", 0),
                executed=appr_counts.get("EXECUTED", 0),
                timed_out=appr_counts.get("TIMED_OUT", 0),
            ),
            risk_distribution=risk_dist,
            active_agents_count=len(sorted_agents),
            active_agents=sorted_agents,
            top_tools=top_tools,
            time_window=window,
        )

    def get_activity(
        self,
        agent_id: Optional[str] = None,
        session_id: Optional[str] = None,
        tool_name: Optional[str] = None,
        decision: Optional[str] = None,
        execution_status: Optional[str] = None,
        risk_level: Optional[str] = None,
        min_risk_score: Optional[int] = None,
        start_time: Optional[str] = None,
        end_time: Optional[str] = None,
        sort_by: str = "timestamp",
        sort_order: SortOrder = SortOrder.DESC,
        limit: int = 50,
        offset: int = 0,
    ) -> AgentActivityResponse:
        """Query sanitized agent execution history with filtering, sorting, and pagination."""
        start_dt, end_dt, window = _validate_time_window(start_time, end_time)

        norm_decision = decision.upper().strip() if decision else None
        if norm_decision and norm_decision not in VALID_DECISIONS:
            raise ValueError(f"Invalid decision '{decision}'. Allowed: {sorted(VALID_DECISIONS)}.")

        norm_risk = risk_level.upper().strip() if risk_level else None
        if norm_risk and norm_risk not in VALID_RISK_LEVELS:
            raise ValueError(f"Invalid risk_level '{risk_level}'. Allowed: {sorted(VALID_RISK_LEVELS)}.")

        allowed_sorts = {"timestamp", "risk_score", "execution_duration_ms", "tool_name", "agent_id", "decision"}
        if sort_by not in allowed_sorts:
            raise ValueError(f"Invalid sort_by '{sort_by}'. Allowed: {sorted(allowed_sorts)}.")

        repo = get_repository()
        rows = repo.query_monitoring_rows(
            "audit_logs",
            eq_filters={
                "agent_id": agent_id,
                "session_id": session_id,
                "tool_name": tool_name,
                "decision": norm_decision,
                "execution_status": execution_status.upper().strip() if execution_status else None,
                "risk_level": norm_risk,
            },
            min_filters={"risk_score": min_risk_score},
        )
        filtered = [r for r in rows if _in_time_window(r.get("timestamp"), start_dt, end_dt)]

        def _sort_key(r: Dict[str, Any]) -> Any:
            if sort_by == "risk_score":
                return (r.get("risk_score") if r.get("risk_score") is not None else -1, r.get("timestamp") or "")
            if sort_by == "execution_duration_ms":
                return (float(r.get("execution_duration_ms") or 0.0), r.get("timestamp") or "")
            return (str(r.get(sort_by) or ""), r.get("timestamp") or "")

        filtered.sort(key=_sort_key, reverse=(sort_order == SortOrder.DESC))
        page_rows, pagination = _paginate(filtered, limit=limit, offset=offset)
        items = [_audit_row_to_activity(r) for r in page_rows]

        return AgentActivityResponse(
            items=items,
            pagination=pagination,
            sort_by=sort_by,
            sort_order=sort_order,
            time_window=window,
        )

    def get_monitored_agents(
        self,
        agent_id: Optional[str] = None,
        limit: int = 50,
        offset: int = 0,
    ) -> MonitoredAgentsResponse:
        """List monitored agents integrating Behavioral DNA, Red Team, and audit stats."""
        from app.orchestrator.pipeline import orchestration_pipeline

        repo = get_repository()
        if agent_id:
            agent_ids = [agent_id]
        else:
            seen = set()
            for r in repo.query_monitoring_rows("audit_logs"):
                if r.get("agent_id"):
                    seen.add(r["agent_id"])
            for p in repo.list_behavioral_profiles():
                if p.get("agent_id"):
                    seen.add(p["agent_id"])
            for a in repo.query_monitoring_rows("approvals"):
                if a.get("agent_id"):
                    seen.add(a["agent_id"])
            agent_ids = sorted(seen)

        summaries: List[MonitoredAgentSummary] = []
        for aid in agent_ids:
            profile = orchestration_pipeline.get_agent_security_profile(aid)
            agent_audits = repo.query_monitoring_rows(
                "audit_logs",
                eq_filters={"agent_id": aid},
                order_col="timestamp",
                order_desc=True,
            )
            last_ts = agent_audits[0]["timestamp"] if agent_audits else None
            approval_req_calls = sum(1 for a in agent_audits if a.get("decision") == "REQUIRE_APPROVAL")
            summaries.append(
                MonitoredAgentSummary(
                    agent_id=aid,
                    total_tool_calls=profile.total_tool_calls,
                    allowed_calls=profile.approved_calls,
                    blocked_calls=profile.blocked_calls,
                    approval_required_calls=approval_req_calls,
                    pending_approvals=profile.approval_pending,
                    behavioral_baseline_established=profile.behavioral_baseline_established,
                    behavioral_sample_count=profile.sample_count,
                    latest_assessment_id=profile.latest_assessment_id,
                    vulnerability_count=profile.vulnerability_count,
                    critical_vulnerabilities=profile.critical_vulnerabilities,
                    top_tools_used=profile.top_tools_used,
                    last_activity_at=last_ts,
                )
            )

        page_items, pagination = _paginate(summaries, limit=limit, offset=offset)
        return MonitoredAgentsResponse(items=page_items, pagination=pagination)

    def get_security_events(
        self,
        source: Optional[str] = None,
        severity: Optional[str] = None,
        agent_id: Optional[str] = None,
        session_id: Optional[str] = None,
        tool_name: Optional[str] = None,
        threat_only: bool = False,
        start_time: Optional[str] = None,
        end_time: Optional[str] = None,
        sort_by: str = "timestamp",
        sort_order: SortOrder = SortOrder.DESC,
        limit: int = 50,
        offset: int = 0,
    ) -> SecurityEventsResponse:
        """Aggregate and normalize security events, alerts, and threat findings."""
        start_dt, end_dt, window = _validate_time_window(start_time, end_time)

        norm_source = source.lower().strip() if source else None
        if norm_source and norm_source not in VALID_EVENT_SOURCES:
            raise ValueError(f"Invalid source '{source}'. Allowed: {sorted(VALID_EVENT_SOURCES)}.")

        norm_sev = severity.upper().strip() if severity else None
        if norm_sev and norm_sev not in VALID_SEVERITIES:
            raise ValueError(f"Invalid severity '{severity}'. Allowed: {sorted(VALID_SEVERITIES)}.")

        allowed_sorts = {"timestamp", "severity", "source"}
        if sort_by not in allowed_sorts:
            raise ValueError(f"Invalid sort_by '{sort_by}'. Allowed: {sorted(allowed_sorts)}.")

        repo = get_repository()
        events: List[SecurityEventItem] = []

        # 1. Prompt Injection events
        if norm_source in (None, "prompt_injection") and not tool_name:
            for r in repo.query_monitoring_rows(
                "prompt_security_logs",
                eq_filters={"agent_id": agent_id, "session_id": session_id},
            ):
                if not _in_time_window(r.get("timestamp"), start_dt, end_dt):
                    continue
                is_threat = bool(r.get("threat_detected"))
                is_susp = bool(r.get("is_suspicious"))
                if not is_threat and not is_susp:
                    continue
                conf = float(r.get("confidence_score") or 0.0)
                sev = "CRITICAL" if (is_threat and conf >= 0.85) else ("HIGH" if is_threat else "MEDIUM")
                masked_prompt = _mask_text_safe(r.get("prompt") or "") or ""
                if len(masked_prompt) > 160:
                    masked_prompt = masked_prompt[:157] + "..."
                events.append(
                    SecurityEventItem(
                        id=r["id"],
                        source="prompt_injection",
                        event_type=str(r.get("category") or "PROMPT_THREAT"),
                        severity=sev,
                        is_threat=is_threat,
                        agent_id=r["agent_id"],
                        session_id=r.get("session_id"),
                        call_id=None,
                        tool_name=None,
                        summary=_mask_text_safe(r.get("explanation")) or "Prompt security alert",
                        details={
                            "confidence_score": conf,
                            "rule_score": r.get("rule_score"),
                            "ml_score": r.get("ml_score"),
                            "matched_rules": _parse_json_list(r.get("matched_rules_json")),
                            "masked_prompt_excerpt": masked_prompt,
                        },
                        timestamp=r["timestamp"],
                    )
                )

        # 2. Sensitive Data exposure events
        if norm_source in (None, "sensitive_data"):
            for r in repo.query_monitoring_rows(
                "sensitive_data_logs",
                eq_filters={"agent_id": agent_id, "session_id": session_id, "tool_name": tool_name},
            ):
                if not _in_time_window(r.get("timestamp"), start_dt, end_dt):
                    continue
                sev = (r.get("severity") or "MEDIUM").upper()
                if sev not in VALID_SEVERITIES:
                    sev = "MEDIUM"
                events.append(
                    SecurityEventItem(
                        id=r["id"],
                        source="sensitive_data",
                        event_type=str(r.get("data_type") or "sensitive_data").upper(),
                        severity=sev,
                        is_threat=(sev in ("HIGH", "CRITICAL")),
                        agent_id=r["agent_id"],
                        session_id=r.get("session_id"),
                        call_id=r.get("call_id"),
                        tool_name=r.get("tool_name"),
                        summary=r.get("explanation") or "Sensitive data exposure detected",
                        details={
                            "data_type": r.get("data_type"),
                            "location": r.get("location"),
                            "masked_value": r.get("masked_value"),
                            "value_hash": r.get("value_hash"),
                        },
                        timestamp=r["timestamp"],
                    )
                )

        # 3. Tool Response Inspection events
        if norm_source in (None, "response_inspection"):
            for r in repo.query_monitoring_rows(
                "tool_response_security_logs",
                eq_filters={"agent_id": agent_id, "session_id": session_id, "tool_name": tool_name},
            ):
                if not _in_time_window(r.get("timestamp"), start_dt, end_dt):
                    continue
                sev = (r.get("overall_severity") or "LOW").upper()
                if sev not in VALID_SEVERITIES:
                    sev = "LOW"
                is_threat = bool(r.get("is_threat"))
                events.append(
                    SecurityEventItem(
                        id=r["id"],
                        source="response_inspection",
                        event_type=f"RESPONSE_{str(r.get('action') or 'INSPECTED').upper()}",
                        severity=sev,
                        is_threat=is_threat,
                        agent_id=r["agent_id"],
                        session_id=r.get("session_id"),
                        call_id=r.get("call_id"),
                        tool_name=r.get("tool_name"),
                        summary=_mask_text_safe(r.get("explanation")) or "Tool response security finding",
                        details={
                            "action": r.get("action"),
                            "findings_count": r.get("findings_count"),
                            "findings": _parse_json_list(r.get("findings_json")),
                            "original_hash": r.get("original_hash"),
                        },
                        timestamp=r["timestamp"],
                    )
                )

        # 4. Intent Verification violation events
        if norm_source in (None, "intent_verification"):
            for r in repo.query_monitoring_rows(
                "intent_verification_logs",
                eq_filters={"agent_id": agent_id, "session_id": session_id, "tool_name": tool_name},
            ):
                if not _in_time_window(r.get("timestamp"), start_dt, end_dt):
                    continue
                dec = (r.get("decision") or "").upper()
                vtype = r.get("violation_type")
                if dec not in ("BLOCK", "REQUIRE_APPROVAL") and not vtype:
                    continue
                sev = "HIGH" if dec == "BLOCK" else "MEDIUM"
                if vtype == "scope_expansion_attempt":
                    sev = "CRITICAL"
                events.append(
                    SecurityEventItem(
                        id=r["id"],
                        source="intent_verification",
                        event_type=(str(vtype).upper() if vtype else f"INTENT_{dec}"),
                        severity=sev,
                        is_threat=(dec == "BLOCK"),
                        agent_id=r["agent_id"],
                        session_id=r.get("session_id"),
                        call_id=r.get("call_id"),
                        tool_name=r.get("tool_name"),
                        summary=_mask_text_safe(r.get("reason")) or "Intent verification alert",
                        details={
                            "scope_id": r.get("scope_id"),
                            "decision": dec,
                            "violation_type": vtype,
                            "arguments": _mask_dict_safe(_parse_json_dict(r.get("arguments_json"))),
                        },
                        timestamp=r["timestamp"],
                    )
                )

        # 5. Revalidation Failure events
        if norm_source in (None, "revalidation") and not tool_name and not session_id:
            approvals_by_id = {
                a["id"]: a for a in repo.query_monitoring_rows("approvals")
            }
            for r in repo.query_monitoring_rows("revalidation_logs"):
                if r.get("passed"):
                    continue
                if not _in_time_window(r.get("revalidated_at"), start_dt, end_dt):
                    continue
                appr = approvals_by_id.get(r.get("approval_id"), {})
                evt_agent = appr.get("agent_id") or "unknown"
                if agent_id and evt_agent != agent_id:
                    continue
                sev = (r.get("risk_level") or "HIGH").upper()
                if sev not in VALID_SEVERITIES:
                    sev = "HIGH"
                events.append(
                    SecurityEventItem(
                        id=r["id"],
                        source="revalidation",
                        event_type="PRE_EXECUTION_REVALIDATION_FAILED",
                        severity=sev,
                        is_threat=True,
                        agent_id=evt_agent,
                        session_id=appr.get("session_id"),
                        call_id=appr.get("call_id"),
                        tool_name=appr.get("tool_name"),
                        summary=_mask_text_safe(r.get("reason")) or "Pre-execution revalidation failed",
                        details={
                            "approval_id": r.get("approval_id"),
                            "decision": r.get("decision"),
                            "risk_score": r.get("risk_score"),
                        },
                        timestamp=r["revalidated_at"],
                    )
                )

        if threat_only:
            events = [e for e in events if e.is_threat]
        if norm_sev:
            events = [e for e in events if e.severity == norm_sev]

        def _sort_key(ev: SecurityEventItem) -> Any:
            if sort_by == "severity":
                return (SEVERITY_RANK.get(ev.severity, 0), ev.timestamp)
            if sort_by == "source":
                return (ev.source, ev.timestamp)
            return ev.timestamp

        events.sort(key=_sort_key, reverse=(sort_order == SortOrder.DESC))
        page_items, pagination = _paginate(events, limit=limit, offset=offset)

        return SecurityEventsResponse(
            items=page_items,
            pagination=pagination,
            sort_by=sort_by,
            sort_order=sort_order,
            time_window=window,
        )

    def get_risk_decisions(
        self,
        agent_id: Optional[str] = None,
        session_id: Optional[str] = None,
        tool_name: Optional[str] = None,
        risk_level: Optional[str] = None,
        decision: Optional[str] = None,
        min_score: Optional[int] = None,
        max_score: Optional[int] = None,
        start_time: Optional[str] = None,
        end_time: Optional[str] = None,
        sort_by: str = "assessed_at",
        sort_order: SortOrder = SortOrder.DESC,
        limit: int = 50,
        offset: int = 0,
    ) -> RiskDecisionsResponse:
        """Query risk assessment scores and policy decisions."""
        start_dt, end_dt, window = _validate_time_window(start_time, end_time)

        if min_score is not None and max_score is not None and min_score > max_score:
            raise ValueError("'min_score' cannot exceed 'max_score'.")

        norm_level = risk_level.upper().strip() if risk_level else None
        if norm_level and norm_level not in VALID_RISK_LEVELS:
            raise ValueError(f"Invalid risk_level '{risk_level}'. Allowed: {sorted(VALID_RISK_LEVELS)}.")

        norm_dec = decision.upper().strip() if decision else None
        if norm_dec and norm_dec not in VALID_DECISIONS:
            raise ValueError(f"Invalid decision '{decision}'. Allowed: {sorted(VALID_DECISIONS)}.")

        allowed_sorts = {"assessed_at", "risk_score", "risk_level", "tool_name"}
        if sort_by not in allowed_sorts:
            raise ValueError(f"Invalid sort_by '{sort_by}'. Allowed: {sorted(allowed_sorts)}.")

        repo = get_repository()
        rows = repo.query_monitoring_rows(
            "contextual_risk_assessments",
            eq_filters={
                "agent_id": agent_id,
                "session_id": session_id,
                "tool_name": tool_name,
                "risk_level": norm_level,
                "decision": norm_dec,
            },
            min_filters={"risk_score": min_score},
            max_filters={"risk_score": max_score},
        )
        filtered = [r for r in rows if _in_time_window(r.get("timestamp"), start_dt, end_dt)]

        dist = _compute_risk_distribution(filtered)

        def _sort_key(r: Dict[str, Any]) -> Any:
            if sort_by == "risk_score":
                return (int(r.get("risk_score") or 0), r.get("timestamp") or "")
            if sort_by == "risk_level":
                return (RISK_RANK.get(str(r.get("risk_level") or "").upper(), 0), r.get("timestamp") or "")
            if sort_by == "tool_name":
                return (r.get("tool_name") or "", r.get("timestamp") or "")
            return r.get("timestamp") or ""

        filtered.sort(key=_sort_key, reverse=(sort_order == SortOrder.DESC))
        page_rows, pagination = _paginate(filtered, limit=limit, offset=offset)

        items: List[RiskDecisionItem] = []
        for r in page_rows:
            factors = _parse_json_list(r.get("factors_json"))
            safe_factors = []
            for f in factors:
                if isinstance(f, dict):
                    fc = dict(f)
                    if fc.get("evidence"):
                        fc["evidence"] = _mask_text_safe(str(fc["evidence"]))
                    if fc.get("description"):
                        fc["description"] = _mask_text_safe(str(fc["description"]))
                    safe_factors.append(fc)
            items.append(
                RiskDecisionItem(
                    id=r["id"],
                    call_id=r["call_id"],
                    agent_id=r["agent_id"],
                    session_id=r.get("session_id"),
                    tool_name=r["tool_name"],
                    risk_score=int(r.get("risk_score") or 0),
                    risk_level=r["risk_level"],
                    decision=r["decision"],
                    contributing_factors=safe_factors,
                    explanation=_mask_text_safe(r.get("explanation")) or "",
                    assessed_at=r["timestamp"],
                )
            )

        return RiskDecisionsResponse(
            items=items,
            pagination=pagination,
            risk_distribution=dist,
            sort_by=sort_by,
            sort_order=sort_order,
            time_window=window,
        )

    def get_tool_calls(
        self,
        decision: Optional[str] = None,
        agent_id: Optional[str] = None,
        session_id: Optional[str] = None,
        tool_name: Optional[str] = None,
        start_time: Optional[str] = None,
        end_time: Optional[str] = None,
        sort_by: str = "timestamp",
        sort_order: SortOrder = SortOrder.DESC,
        limit: int = 50,
        offset: int = 0,
    ) -> ToolCallsResponse:
        """Retrieve blocked, allowed, and approval-required tool calls with summary counts."""
        start_dt, end_dt, window = _validate_time_window(start_time, end_time)

        norm_dec = decision.upper().strip() if decision else None
        if norm_dec and norm_dec not in VALID_DECISIONS:
            raise ValueError(f"Invalid decision '{decision}'. Allowed: {sorted(VALID_DECISIONS)}.")

        allowed_sorts = {"timestamp", "risk_score", "execution_duration_ms", "tool_name", "decision"}
        if sort_by not in allowed_sorts:
            raise ValueError(f"Invalid sort_by '{sort_by}'. Allowed: {sorted(allowed_sorts)}.")

        repo = get_repository()
        rows = repo.query_monitoring_rows(
            "audit_logs",
            eq_filters={
                "agent_id": agent_id,
                "session_id": session_id,
                "tool_name": tool_name,
            },
        )
        in_window = [r for r in rows if _in_time_window(r.get("timestamp"), start_dt, end_dt)]

        counts = Counter(r.get("decision") for r in in_window)
        decision_counts = ToolCallDecisionCounts(
            ALLOW=counts.get("ALLOW", 0),
            BLOCK=counts.get("BLOCK", 0),
            REQUIRE_APPROVAL=counts.get("REQUIRE_APPROVAL", 0),
            ERROR=counts.get("ERROR", 0),
        )

        filtered = [r for r in in_window if not norm_dec or r.get("decision") == norm_dec]

        def _sort_key(r: Dict[str, Any]) -> Any:
            if sort_by == "risk_score":
                return (r.get("risk_score") if r.get("risk_score") is not None else -1, r.get("timestamp") or "")
            if sort_by == "execution_duration_ms":
                return (float(r.get("execution_duration_ms") or 0.0), r.get("timestamp") or "")
            return (str(r.get(sort_by) or ""), r.get("timestamp") or "")

        filtered.sort(key=_sort_key, reverse=(sort_order == SortOrder.DESC))
        page_rows, pagination = _paginate(filtered, limit=limit, offset=offset)
        items = [_audit_row_to_activity(r) for r in page_rows]

        return ToolCallsResponse(
            items=items,
            decision_counts=decision_counts,
            pagination=pagination,
            sort_by=sort_by,
            sort_order=sort_order,
            time_window=window,
        )

    def get_approvals_audit(
        self,
        approval_status: Optional[str] = None,
        agent_id: Optional[str] = None,
        session_id: Optional[str] = None,
        tool_name: Optional[str] = None,
        start_time: Optional[str] = None,
        end_time: Optional[str] = None,
        sort_by: str = "requested_at",
        sort_order: SortOrder = SortOrder.DESC,
        limit: int = 50,
        offset: int = 0,
    ) -> ApprovalsAuditResponse:
        """Retrieve sanitized approval statuses and enriched audit records."""
        start_dt, end_dt, window = _validate_time_window(start_time, end_time)

        norm_status = approval_status.upper().strip() if approval_status else None
        if norm_status and norm_status not in VALID_APPROVAL_STATUSES:
            raise ValueError(
                f"Invalid status '{approval_status}'. Allowed: {sorted(VALID_APPROVAL_STATUSES)}."
            )

        allowed_sorts = {"requested_at", "reviewed_at", "executed_at", "status", "risk_score"}
        if sort_by not in allowed_sorts:
            raise ValueError(f"Invalid sort_by '{sort_by}'. Allowed: {sorted(allowed_sorts)}.")

        repo = get_repository()
        rows = repo.query_monitoring_rows(
            "approvals",
            eq_filters={
                "agent_id": agent_id,
                "session_id": session_id,
                "tool_name": tool_name,
            },
        )
        in_window = [r for r in rows if _in_time_window(r.get("requested_at"), start_dt, end_dt)]

        status_counter = Counter((r.get("status") or "").upper() for r in in_window)
        status_counts = ApprovalSummaryMetrics(
            total=len(in_window),
            pending=status_counter.get("PENDING", 0),
            approved=status_counter.get("APPROVED", 0),
            rejected=status_counter.get("REJECTED", 0),
            executed=status_counter.get("EXECUTED", 0),
            timed_out=status_counter.get("TIMED_OUT", 0),
        )

        enriched_map = {
            e["approval_id"]: e
            for e in repo.query_monitoring_rows("enriched_approvals")
            if e.get("approval_id")
        }

        filtered = [r for r in in_window if not norm_status or (r.get("status") or "").upper() == norm_status]

        def _sort_key(r: Dict[str, Any]) -> Any:
            if sort_by == "risk_score":
                enr = enriched_map.get(r["id"], {})
                return (enr.get("risk_score") if enr.get("risk_score") is not None else -1, r.get("requested_at") or "")
            return (str(r.get(sort_by) or ""), r.get("requested_at") or "")

        filtered.sort(key=_sort_key, reverse=(sort_order == SortOrder.DESC))
        page_rows, pagination = _paginate(filtered, limit=limit, offset=offset)

        items = [self._to_approval_audit_item(r, enriched_map.get(r["id"])) for r in page_rows]

        return ApprovalsAuditResponse(
            items=items,
            status_counts=status_counts,
            pagination=pagination,
            sort_by=sort_by,
            sort_order=sort_order,
            time_window=window,
        )

    def get_approval_audit_detail(self, approval_id: str) -> Optional[ApprovalAuditDetail]:
        """Return full sanitized audit detail for a single approval request."""
        repo = get_repository()
        rows = repo.query_monitoring_rows("approvals", eq_filters={"id": approval_id})
        if not rows:
            return None
        row = rows[0]
        enriched_rows = repo.query_monitoring_rows("enriched_approvals", eq_filters={"approval_id": approval_id})
        enriched = enriched_rows[0] if enriched_rows else None
        reval_rows = repo.query_monitoring_rows(
            "revalidation_logs",
            eq_filters={"approval_id": approval_id},
            order_col="revalidated_at",
            order_desc=True,
        )

        base = self._to_approval_audit_item(row, enriched)
        risk_factors = _parse_json_list(enriched.get("risk_factors_json")) if enriched else []
        red_team_findings = _parse_json_list(enriched.get("red_team_findings_json")) if enriched else []
        safe_revals = [
            {
                "id": rv["id"],
                "passed": bool(rv.get("passed")),
                "risk_score": rv.get("risk_score"),
                "risk_level": rv.get("risk_level"),
                "decision": rv.get("decision"),
                "reason": _mask_text_safe(rv.get("reason")),
                "revalidated_at": rv.get("revalidated_at"),
            }
            for rv in reval_rows
        ]

        return ApprovalAuditDetail(
            **base.model_dump(),
            risk_factors=risk_factors,
            behavioral_anomaly_score=enriched.get("behavioral_anomaly_score") if enriched else None,
            red_team_findings=red_team_findings,
            enriched_reason=_mask_text_safe(enriched.get("enriched_reason")) if enriched else None,
            revalidation_history=safe_revals,
        )

    @staticmethod
    def _to_approval_audit_item(
        row: Dict[str, Any],
        enriched: Optional[Dict[str, Any]],
    ) -> ApprovalAuditItem:
        """Build ApprovalAuditItem, stripping auth tokens and masking sensitive values."""
        args_dict = _mask_dict_safe(_parse_json_dict(row.get("arguments_json")))
        return ApprovalAuditItem(
            id=row["id"],
            call_id=row["call_id"],
            agent_id=row["agent_id"],
            session_id=row["session_id"],
            tool_name=row["tool_name"],
            arguments=args_dict,
            status=row["status"],
            reason=_mask_text_safe(row.get("reason")) or "",
            requested_at=row["requested_at"],
            reviewed_at=row.get("reviewed_at"),
            reviewer_id=row.get("reviewer_id"),
            review_comment=_mask_text_safe(row.get("review_comment")),
            executed_at=row.get("executed_at"),
            execution_result=_mask_text_safe(row.get("execution_result")),
            timeout_seconds=int(row.get("timeout_seconds") or 300),
            risk_score=enriched.get("risk_score") if enriched else None,
            risk_level=enriched.get("risk_level") if enriched else None,
            intent_scope_id=enriched.get("intent_scope_id") if enriched else None,
            intent_violation_type=enriched.get("intent_violation_type") if enriched else None,
            expires_at=enriched.get("expires_at") if enriched else None,
            revalidated_at=enriched.get("revalidated_at") if enriched else None,
            revalidation_result=enriched.get("revalidation_result") if enriched else None,
        )


monitoring_service = SecurityMonitoringService()
