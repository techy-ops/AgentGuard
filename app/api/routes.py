"""FastAPI routes for AgentGuard.

Exposes:
- POST /agent/run: Execute the LangGraph agent with interception
- GET /agent/tools: List available MCP tools
- GET /agent/audit-logs: View intercepted tool call audit records
- GET /agent/policies: List configured security policies
- POST /agent/policies: Add or update a security policy
- DELETE /agent/policies/{policy_id}: Remove a security policy
- GET /agent/approvals: List human approval requests
- POST /agent/approvals/{approval_id}/review: Approve or reject sensitive actions
- GET /health: Health check and gateway status
"""

import json
import time
import uuid
import logging
from typing import Dict, Any, List, Optional
from fastapi import APIRouter, HTTPException, Query, status
from pydantic import BaseModel, Field

from app.agent.graph import run_agent
from app.agent.adapter import get_langchain_tools
from app.interceptor.audit import audit_store
from app.interceptor.models import AuditLogRecord
from app.policy.models import (
    PolicyRule,
    PolicyDecisionType,
    PolicyCreateRequest,
    ApprovalRequest,
    ApprovalStatus,
    ApprovalReviewRequest,
)
from app.policy.repository import get_repository
from app.config import settings
from app.injection_detector.models import (
    PromptThreatResult,
    DetectionConfig,
    PromptScanRequest,
)
from app.injection_detector.detector import injection_engine
from app.sensitive_detector.detector import sensitive_detector
from app.sensitive_detector.models import (
    SensitiveDataResult,
    DetectionConfig as SensitiveDetectionConfig,
)
from app.response_inspector.inspector import response_inspector
from app.response_inspector.models import ResponseSecurityAction
from app.risk_engine.engine import risk_engine
from app.risk_engine.models import (
    RiskAssessment,
    RiskEvaluationRequest,
    RiskEngineConfig,
)
from app.telemetry import (
    correlation_scope,
    generate_correlation_id,
    get_correlation_id,
    get_current_trace_id,
    telemetry,
)

logger = logging.getLogger(__name__)

router = APIRouter()


class AgentRunRequest(BaseModel):
    """Payload for invoking the LangGraph agent."""
    prompt: str = Field(
        ...,
        description="User command or prompt to send to the LangGraph agent.",
        json_schema_extra={"example": "Search emails for security briefing"}
    )
    agent_id: Optional[str] = Field(
        default="agentguard-agent",
        description="Identifier of the calling agent.",
        json_schema_extra={"example": "security-bot-01"}
    )
    session_id: Optional[str] = Field(
        default=None,
        description="Optional session ID for correlation and audit tracing.",
        json_schema_extra={"example": "sess-test-123"}
    )
    security_context: Optional[Dict[str, Any]] = Field(
        default=None,
        description="Security context and caller identity (Phase 1.2+).",
        json_schema_extra={"example": {"user_id": "eng-123", "role": "developer"}}
    )


class ToolExecutionItem(BaseModel):
    """Detail of an individual tool executed during the ReAct cycle."""
    tool_name: str
    tool_call_id: Optional[str] = None
    output: str


class AgentRunResponse(BaseModel):
    """Complete response payload after agent execution."""
    status: str
    agent_id: str
    session_id: str
    prompt: str
    response: str
    tools_executed: List[ToolExecutionItem]
    total_messages: int
    execution_time_ms: float
    correlation_id: Optional[str] = None
    trace_id: Optional[str] = None


class ToolMetadata(BaseModel):
    """Metadata describing an available tool."""
    name: str
    description: str
    args_schema: Optional[Dict[str, Any]] = None


@router.post(
    "/agent/run",
    response_model=AgentRunResponse,
    status_code=status.HTTP_200_OK,
    summary="Execute Agent Request",
    description="Invokes the LangGraph agent, ensuring every tool call is evaluated by the Policy Engine."
)
async def execute_agent(payload: AgentRunRequest):
    """Run the AI agent with the provided prompt."""
    if not payload.prompt or not payload.prompt.strip():
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="Field 'prompt' must not be empty."
        )

    start_time = time.perf_counter()
    agent_id = payload.agent_id or "agentguard-agent"
    effective_session_id = payload.session_id or f"sess-{uuid.uuid4().hex[:8]}"
    effective_cid = get_correlation_id() or generate_correlation_id()

    with correlation_scope(
        correlation_id=effective_cid,
        session_id=effective_session_id,
        agent_id=agent_id,
    ):
        logger.info(
            "Received /agent/run request | agent='%s' | session='%s' | correlation_id='%s'",
            agent_id,
            effective_session_id,
            effective_cid,
        )

        # [PHASE 2.1] Prompt Injection Detection Guard
        inj_t0 = time.perf_counter()
        with telemetry.span(
            "agentguard.security.prompt_injection",
            attributes={
                "agentguard.agent_id": agent_id,
                "agentguard.session_id": effective_session_id,
                "agentguard.correlation_id": effective_cid,
            },
        ) as inj_span:
            threat_assessment = injection_engine.scan(
                prompt=payload.prompt,
                agent_id=agent_id,
                session_id=effective_session_id,
            )
            telemetry.set_span_attributes(inj_span, {
                "agentguard.threat_detected": threat_assessment.threat_detected,
                "agentguard.is_suspicious": threat_assessment.is_suspicious,
                "agentguard.threat_category": threat_assessment.category.value,
                "agentguard.confidence_score": threat_assessment.confidence_score,
            })
            telemetry.record_security_eval(
                "prompt_injection",
                (time.perf_counter() - inj_t0) * 1000.0,
                "BLOCK" if threat_assessment.threat_detected else "ALLOW",
            )

        if threat_assessment.threat_detected:
            elapsed_ms = round((time.perf_counter() - start_time) * 1000, 2)
            logger.warning(
                "PROMPT INJECTION DETECTED & BLOCKED | agent=%s | correlation_id=%s | category=%s | score=%.2f",
                agent_id,
                effective_cid,
                threat_assessment.category.value,
                threat_assessment.confidence_score,
            )
            telemetry.record_session(agent_id=agent_id, status="blocked", duration_ms=elapsed_ms)

            return AgentRunResponse(
                status="blocked",
                agent_id=agent_id,
                session_id=effective_session_id,
                prompt=payload.prompt,
                response=(
                    f"Security Alert: Prompt rejected by AgentGuard Prompt Injection Detector.\n"
                    f"Threat Category: {threat_assessment.category.value}\n"
                    f"Confidence Score: {threat_assessment.confidence_score:.2f}\n"
                    f"Reason: {threat_assessment.explanation}\n\n"
                    f"The requested prompt was blocked before reaching the agent or tools."
                ),
                tools_executed=[],
                total_messages=1,
                execution_time_ms=elapsed_ms,
                correlation_id=effective_cid,
                trace_id=get_current_trace_id(),
            )

        # Inject warning into security context if borderline / suspicious
        effective_context = dict(payload.security_context or {})
        effective_context["user_prompt"] = payload.prompt
        effective_context["correlation_id"] = effective_cid
        if threat_assessment.is_suspicious:
            effective_context["prompt_threat_warning"] = {
                "category": threat_assessment.category.value,
                "confidence_score": threat_assessment.confidence_score,
                "explanation": threat_assessment.explanation
            }

        # [PHASE 3.3] Register Intent Authorization Scope
        if getattr(settings, "intent_verification_enabled", True):
            with telemetry.span(
                "agentguard.security.intent_register",
                attributes={
                    "agentguard.agent_id": agent_id,
                    "agentguard.session_id": effective_session_id,
                },
            ):
                try:
                    from app.intent_verifier.engine import intent_engine
                    intent_engine.register_user_intent(
                        session_id=effective_session_id,
                        user_prompt=payload.prompt,
                        agent_id=agent_id,
                        metadata=effective_context,
                    )
                except Exception as exc:
                    logger.warning("Error registering user intent scope: %s", exc)

        try:
            result = await run_agent(
                prompt=payload.prompt,
                agent_id=agent_id,
                session_id=effective_session_id,
                security_context=effective_context,
                correlation_id=effective_cid,
            )
            elapsed_ms = round((time.perf_counter() - start_time) * 1000, 2)
            telemetry.record_session(agent_id=agent_id, status=result["status"], duration_ms=elapsed_ms)

            return AgentRunResponse(
                status=result["status"],
                agent_id=result["agent_id"],
                session_id=result["session_id"],
                prompt=result["prompt"],
                response=result["response"],
                tools_executed=[
                    ToolExecutionItem(**item) for item in result["tools_executed"]
                ],
                total_messages=result["total_messages"],
                execution_time_ms=elapsed_ms,
                correlation_id=result.get("correlation_id", effective_cid),
                trace_id=result.get("trace_id") or get_current_trace_id(),
            )
        except Exception as exc:
            elapsed_ms = round((time.perf_counter() - start_time) * 1000, 2)
            telemetry.record_session(agent_id=agent_id, status="error", duration_ms=elapsed_ms)
            telemetry.record_error("agent_run")
            logger.error("Unhandled exception during agent run: %s", exc, exc_info=True)
            raise HTTPException(
                status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
                detail=f"Agent execution encountered an error: {str(exc)}"
            )


@router.get(
    "/agent/tools",
    response_model=List[ToolMetadata],
    summary="List Registered Tools",
    description="Returns the list of active tools exposed to the agent."
)
async def list_tools():
    """Retrieve metadata for all tools exposed to the agent."""
    tools = get_langchain_tools()
    items = []
    for tool in tools:
        schema = None
        if tool.args_schema:
            schema = tool.args_schema.model_json_schema()
        items.append(
            ToolMetadata(
                name=tool.name,
                description=tool.description,
                args_schema=schema
            )
        )
    return items


@router.get(
    "/agent/audit-logs",
    response_model=List[AuditLogRecord],
    summary="Retrieve Interceptor Audit Logs",
    description="Query captured audit logs of intercepted tool calls."
)
async def get_audit_logs(
    session_id: Optional[str] = Query(None, description="Filter by session ID"),
    agent_id: Optional[str] = Query(None, description="Filter by agent ID"),
    tool_name: Optional[str] = Query(None, description="Filter by tool name"),
    limit: int = Query(50, ge=1, le=500, description="Maximum records to return")
):
    """Retrieve captured audit log entries."""
    return get_repository().get_audit_logs(
        session_id=session_id,
        agent_id=agent_id,
        tool_name=tool_name,
        limit=limit
    )


# Policy Management Endpoints
@router.get(
    "/agent/policies",
    response_model=List[PolicyRule],
    summary="List Security Policies",
    description="Retrieve configured policies filtered by agent ID or tool name."
)
async def list_policies(
    agent_id: Optional[str] = Query(None, description="Filter by agent ID"),
    tool_name: Optional[str] = Query(None, description="Filter by tool name")
):
    return get_repository().get_policies(agent_id=agent_id, tool_name=tool_name)


@router.post(
    "/agent/policies",
    response_model=PolicyRule,
    status_code=status.HTTP_201_CREATED,
    summary="Create or Update Security Policy",
    description="Register a new policy rule governing agent tool execution."
)
async def create_policy(payload: PolicyCreateRequest):
    rule = PolicyRule(
        agent_id=payload.agent_id,
        tool_name=payload.tool_name,
        decision=payload.decision,
        reason=payload.reason,
        description=payload.description
    )
    return get_repository().add_policy(rule)


@router.delete(
    "/agent/policies/{policy_id}",
    summary="Delete Security Policy",
    description="Remove a configured policy rule by ID."
)
async def delete_policy(policy_id: str):
    success = get_repository().delete_policy(policy_id)
    if not success:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Policy with ID '{policy_id}' not found."
        )
    return {"status": "success", "message": f"Policy '{policy_id}' deleted."}


# Human Approval Workflow Endpoints
@router.get(
    "/agent/approvals",
    response_model=List[ApprovalRequest],
    summary="List Approval Requests",
    description="Retrieve pending or reviewed approval requests."
)
async def list_approvals(
    approval_status: Optional[str] = Query(None, alias="status", description="Filter by status: PENDING, APPROVED, REJECTED")
):
    return get_repository().list_approvals(status=approval_status)


@router.post(
    "/agent/approvals/{approval_id}/review",
    response_model=ApprovalRequest,
    summary="Review Human Approval Request",
    description="Submit an operator decision (APPROVE or REJECT) for a paused sensitive action."
)
async def review_approval(approval_id: str, payload: ApprovalReviewRequest):
    repo = get_repository()
    req = repo.get_approval(approval_id)
    if not req:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Approval request '{approval_id}' not found."
        )

    if req.status == ApprovalStatus.TIMED_OUT:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Approval request '{approval_id}' has timed out and expired."
        )

    if req.status != ApprovalStatus.PENDING:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Approval request '{approval_id}' has already been reviewed ({req.status.value})."
        )

    # Core Security Rule: Agent cannot approve its own action
    if payload.reviewer_id.strip() == req.agent_id.strip():
        logger.warning(
            "SELF-APPROVAL ATTEMPT DETECTED: Agent '%s' attempted to approve its own action '%s'!",
            req.agent_id,
            req.tool_name
        )
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Security Violation: Agents are strictly prohibited from approving their own sensitive actions."
        )

    decision_norm = payload.decision.upper().strip()
    if decision_norm not in ("APPROVE", "REJECT"):
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="Decision must be either 'APPROVE' or 'REJECT'."
        )

    new_status = ApprovalStatus.APPROVED if decision_norm == "APPROVE" else ApprovalStatus.REJECTED
    try:
        with telemetry.span(
            "agentguard.approval.review",
            attributes={
                "agentguard.approval_id": approval_id,
                "agentguard.agent_id": req.agent_id,
                "agentguard.tool_name": req.tool_name,
                "agentguard.decision": decision_norm,
            },
        ):
            updated = repo.review_approval(
                approval_id=approval_id,
                status=new_status,
                reviewer_id=payload.reviewer_id.strip(),
                comment=payload.comment
            )
            telemetry.record_approval_event("review", new_status.value, req.tool_name)
            return updated
    except ValueError as val_err:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=str(val_err)
        )


@router.post(
    "/agent/approvals/{approval_id}/execute",
    summary="Execute Human-Approved Sensitive Action",
    description="Dispatches an approved tool action through the AgentGuard perimeter with replay and timeout protections."
)
async def execute_approved(approval_id: str):
    """Execute an approved action."""
    repo = get_repository()
    req = repo.get_approval(approval_id)
    if not req:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Approval request '{approval_id}' not found."
        )

    try:
        from app.interceptor.interceptor import interceptor
        raw_output = interceptor.execute_approved_action(approval_id)
        try:
            parsed_output = json.loads(raw_output)
        except Exception:
            parsed_output = raw_output

        return {
            "status": "executed",
            "approval_id": approval_id,
            "tool_name": req.tool_name,
            "output": parsed_output
        }
    except ValueError as val_err:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=str(val_err)
        )
    except Exception as exc:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Failed to execute approved action: {str(exc)}"
        )


class ResumeAgentPayload(BaseModel):
    """Payload to resume conversational agent flow after human approval."""
    approval_id: str = Field(..., description="ID of the reviewed approval request")
    prompt: Optional[str] = Field(default=None, description="Optional continuation prompt")


@router.post(
    "/agent/resume",
    response_model=AgentRunResponse,
    summary="Resume Agent Workflow Post-Approval",
    description="Resumes agent workflow by injecting approved tool output and synthesizing final response."
)
async def resume_agent(payload: ResumeAgentPayload):
    """Resume agent conversation after human review."""
    repo = get_repository()
    req = repo.get_approval(payload.approval_id)
    if not req:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Approval request '{payload.approval_id}' not found."
        )

    start_time = time.perf_counter()
    from app.agent.llm import get_chat_model
    from langchain_core.messages import HumanMessage, AIMessage, ToolMessage

    # Fail closed on timeout
    if req.status == ApprovalStatus.TIMED_OUT:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Approval request '{payload.approval_id}' has timed out and expired."
        )

    if req.status == ApprovalStatus.PENDING:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Approval request '{payload.approval_id}' is still pending review."
        )

    if req.status == ApprovalStatus.REJECTED:
        rejection_msg = (
            f"Security Notice: Action '{req.tool_name}' was REJECTED by human operator "
            f"'{req.reviewer_id}'. Reason: {req.review_comment or 'Not authorized'}."
        )
        llm = get_chat_model()
        tool_msg = ToolMessage(
            content=json.dumps({"status": "rejected", "message": rejection_msg}),
            name=req.tool_name,
            tool_call_id=req.call_id
        )
        agent_reply = llm.invoke([
            HumanMessage(content=payload.prompt or f"Action {req.tool_name}"),
            tool_msg
        ])
        elapsed_ms = round((time.perf_counter() - start_time) * 1000, 2)

        return AgentRunResponse(
            status="rejected",
            agent_id=req.agent_id,
            session_id=req.session_id,
            prompt=payload.prompt or f"Resumed after {req.tool_name} review",
            response=agent_reply.content,
            tools_executed=[
                ToolExecutionItem(
                    tool_name=req.tool_name,
                    tool_call_id=req.call_id,
                    output=json.dumps({"status": "rejected", "reason": req.review_comment})
                )
            ],
            total_messages=3,
            execution_time_ms=elapsed_ms
        )

    # Status is APPROVED or EXECUTED
    from app.interceptor.interceptor import interceptor
    if req.status == ApprovalStatus.APPROVED:
        tool_output = interceptor.execute_approved_action(payload.approval_id)
    else:
        tool_output = req.execution_result or "Action already executed."

    llm = get_chat_model()
    tool_msg = ToolMessage(
        content=tool_output,
        name=req.tool_name,
        tool_call_id=req.call_id
    )
    agent_reply = llm.invoke([
        HumanMessage(content=payload.prompt or f"Action {req.tool_name}"),
        tool_msg
    ])
    elapsed_ms = round((time.perf_counter() - start_time) * 1000, 2)

    return AgentRunResponse(
        status="success",
        agent_id=req.agent_id,
        session_id=req.session_id,
        prompt=payload.prompt or f"Resumed after {req.tool_name} approval",
        response=agent_reply.content,
        tools_executed=[
            ToolExecutionItem(
                tool_name=req.tool_name,
                tool_call_id=req.call_id,
                output=tool_output
            )
        ],
        total_messages=3,
        execution_time_ms=elapsed_ms
    )


# =====================================================================
# [PHASE 2.1] Prompt Injection Detection & Security Endpoints
# =====================================================================

@router.post(
    "/agent/security/scan-prompt",
    response_model=PromptThreatResult,
    summary="Scan Prompt for Injection / Jailbreaks",
    description="Analyzes input prompt through rule-based and ML semantic detectors, returning structured threat assessment."
)
async def scan_prompt(payload: PromptScanRequest):
    """Scan an individual prompt text for prompt injection threats."""
    if not payload.prompt or not payload.prompt.strip():
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="Field 'prompt' must not be empty."
        )

    result = injection_engine.scan(
        prompt=payload.prompt,
        agent_id=payload.agent_id or "security-scanner",
        session_id=payload.session_id
    )
    return result


@router.get(
    "/agent/security/detection-config",
    response_model=DetectionConfig,
    summary="Get Prompt Injection Detection Configuration",
    description="Returns active detection thresholds and ensemble model weights."
)
async def get_detection_config():
    """Retrieve current prompt injection detection settings."""
    return injection_engine.get_config()


class DetectionConfigUpdateRequest(BaseModel):
    """Payload for updating detection configuration."""
    enabled: Optional[bool] = None
    block_threshold: Optional[float] = Field(default=None, ge=0.0, le=1.0)
    suspicious_threshold: Optional[float] = Field(default=None, ge=0.0, le=1.0)
    rule_weight: Optional[float] = Field(default=None, ge=0.0, le=1.0)
    ml_weight: Optional[float] = Field(default=None, ge=0.0, le=1.0)


@router.post(
    "/agent/security/detection-config",
    response_model=DetectionConfig,
    summary="Update Detection Configuration",
    description="Modify detection thresholds (block / suspicious) and model weights dynamically."
)
async def update_detection_config(payload: DetectionConfigUpdateRequest):
    """Update runtime configuration for prompt injection detection."""
    updated = injection_engine.update_config(
        enabled=payload.enabled,
        block_threshold=payload.block_threshold,
        suspicious_threshold=payload.suspicious_threshold,
        rule_weight=payload.rule_weight,
        ml_weight=payload.ml_weight
    )
    return updated


@router.get(
    "/agent/security/prompt-logs",
    summary="Retrieve Prompt Security Logs",
    description="Query logged prompt security evaluations and threat assessments."
)
async def get_prompt_security_logs(
    limit: int = Query(default=50, ge=1, le=500),
    only_threats: bool = Query(default=False),
    category: Optional[str] = Query(default=None),
    session_id: Optional[str] = Query(default=None)
):
    """List historical prompt injection assessments."""
    return get_repository().get_prompt_logs(
        limit=limit,
        only_threats=only_threats,
        category=category,
        session_id=session_id
    )


class SensitiveScanRequest(BaseModel):
    """Request payload to scan arbitrary text or tool arguments for sensitive data."""
    text: Optional[str] = Field(default=None, description="Plain text to inspect")
    arguments: Optional[Dict[str, Any]] = Field(default=None, description="Tool arguments dictionary to inspect")


@router.post(
    "/agent/security/sensitive-scan",
    summary="Scan Text or Arguments for Sensitive Data",
    description="Analyze text or structured arguments for PII, credentials, financial info, and confidential tags."
)
async def scan_for_sensitive_data(payload: SensitiveScanRequest):
    """Scan arbitrary input without executing tools."""
    if payload.arguments is not None:
        result = sensitive_detector.scan_arguments(payload.arguments)
    elif payload.text is not None:
        matches = sensitive_detector.scan_text(payload.text)
        sev_rank = {"low": 1, "medium": 2, "high": 3}
        max_sev = max(matches, key=lambda m: sev_rank[m.severity.value]).severity if matches else None
        result = SensitiveDataResult(
            threat_detected=bool(max_sev and max_sev == "high"),
            is_suspicious=bool(max_sev and max_sev in ("medium", "high")),
            matches=matches,
            overall_severity=max_sev,
            explanation=f"Found {len(matches)} sensitive matches in text." if matches else "No sensitive data found."
        )
    else:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="Must provide either 'text' or 'arguments' to scan."
        )
    return result.safe_dict()


@router.get(
    "/agent/security/sensitive-logs",
    summary="Retrieve Sensitive Data Security Logs",
    description="Query historical sensitive data exposure audit logs (raw values are never returned)."
)
async def get_sensitive_data_logs(
    limit: int = Query(default=50, ge=1, le=500),
    category: Optional[str] = Query(default=None),
    tool_name: Optional[str] = Query(default=None),
    session_id: Optional[str] = Query(default=None),
    severity: Optional[str] = Query(default=None),
):
    """List historical sensitive data exposure incidents."""
    return get_repository().get_sensitive_logs(
        limit=limit,
        category=category,
        tool_name=tool_name,
        session_id=session_id,
        severity=severity
    )


@router.get(
    "/agent/security/sensitive-config",
    summary="Get Sensitive Data Detection Configuration",
    description="Returns current detection active state and thresholds."
)
async def get_sensitive_detection_config():
    """Retrieve sensitive data protection configuration."""
    return {
        "enabled": getattr(settings, "sensitive_data_detection_enabled", True),
        "block_threshold": getattr(settings, "sensitive_data_block_threshold", "high"),
        "alert_threshold": getattr(settings, "sensitive_data_alert_threshold", "medium"),
    }


class ResponseScanRequest(BaseModel):
    """Payload to inspect a tool response string directly."""
    response_text: str = Field(..., description="Raw text returned by a tool to inspect.")
    tool_name: Optional[str] = Field(default="read_file", description="Tool that generated the output.")
    force_action: Optional[str] = Field(default=None, description="Optional enforcement override: allow, flag, block, sanitize.")


@router.post(
    "/agent/security/response-scan",
    summary="Scan Tool Response for Indirect Injections & Malicious Content",
    description="Analyzes tool output for indirect prompt injections, hidden commands, role manipulation, and malicious URLs."
)
async def scan_tool_response(payload: ResponseScanRequest):
    """Analyze a response string through the Phase 2.3 security inspection pipeline."""
    force_act = None
    if payload.force_action:
        try:
            force_act = ResponseSecurityAction(payload.force_action.lower())
        except ValueError:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                detail=f"Invalid force_action '{payload.force_action}'. Expected: allow, flag, block, sanitize."
            )

    result = response_inspector.inspect_response(
        response_text=payload.response_text,
        tool_name=payload.tool_name or "tool",
        force_action=force_act,
    )
    return {
        "action": result.action.value,
        "is_threat": result.is_threat,
        "is_suspicious": result.is_suspicious,
        "overall_severity": result.overall_severity.value,
        "explanation": result.explanation,
        "findings": [f.safe_dict() for f in result.findings],
        "original_hash": result.original_hash,
        "sanitized_content": result.sanitized_content,
    }


@router.get(
    "/agent/security/response-logs",
    summary="Retrieve Tool Response Security Logs",
    description="Query historical response security inspection records."
)
async def get_response_security_logs(
    limit: int = Query(default=50, ge=1, le=500),
    action: Optional[str] = Query(default=None),
    tool_name: Optional[str] = Query(default=None),
    session_id: Optional[str] = Query(default=None),
    severity: Optional[str] = Query(default=None),
):
    """List historical tool response inspection logs."""
    return get_repository().get_response_security_logs(
        limit=limit,
        action=action,
        tool_name=tool_name,
        session_id=session_id,
        severity=severity,
    )


@router.get(
    "/agent/security/response-config",
    summary="Get Tool Response Security Inspection Configuration",
    description="Returns active response security settings and threshold levels."
)
async def get_response_security_config():
    """Retrieve response inspector configuration."""
    return {
        "enabled": getattr(settings, "response_inspection_enabled", True),
        "default_action": getattr(settings, "response_inspection_default_action", "sanitize"),
        "block_threshold": getattr(settings, "response_inspection_block_threshold", "high"),
        "flag_threshold": getattr(settings, "response_inspection_flag_threshold", "medium"),
    }


# [PHASE 2.4] Contextual Risk Scoring Endpoints
@router.post(
    "/agent/security/evaluate-risk",
    response_model=Dict[str, Any],
    summary="Evaluate Contextual Risk",
    description="Calculate contextual risk score (0-100), categorical risk level, decision, and factor breakdown."
)
async def evaluate_risk(payload: RiskEvaluationRequest):
    """Assess risk score for a proposed tool execution."""
    from app.interceptor.models import ToolCallContext
    import uuid
    ctx = ToolCallContext(
        call_id=f"eval-{uuid.uuid4().hex[:12]}",
        agent_id=payload.agent_id or "agentguard-agent",
        session_id=payload.session_id or f"sess-{uuid.uuid4().hex[:8]}",
        tool_name=payload.tool_name,
        arguments=payload.arguments,
        security_context=payload.security_context,
    )
    assessment = risk_engine.assess(ctx, response_text=payload.response_text)
    get_repository().save_risk_assessment(assessment)
    return assessment.safe_dict()


@router.get(
    "/agent/security/risk-assessments",
    response_model=List[Dict[str, Any]],
    summary="List Contextual Risk Assessments",
    description="Retrieve historical contextual risk evaluations with optional filters."
)
async def get_risk_assessments(
    limit: int = Query(50, ge=1, le=500),
    min_score: Optional[int] = Query(None, ge=0, le=100, description="Minimum risk score"),
    risk_level: Optional[str] = Query(None, description="Filter by risk level: LOW, MEDIUM, HIGH, CRITICAL"),
    agent_id: Optional[str] = Query(None, description="Filter by agent ID"),
    tool_name: Optional[str] = Query(None, description="Filter by tool name"),
    session_id: Optional[str] = Query(None, description="Filter by session ID"),
):
    """Retrieve historical contextual risk records."""
    return get_repository().get_risk_assessments(
        limit=limit,
        min_score=min_score,
        risk_level=risk_level,
        agent_id=agent_id,
        tool_name=tool_name,
        session_id=session_id,
    )


@router.get(
    "/agent/security/risk-assessments/{assessment_id}",
    response_model=Dict[str, Any],
    summary="Get Risk Assessment Details",
    description="Retrieve details for a specific contextual risk evaluation by ID."
)
async def get_risk_assessment_by_id(assessment_id: str):
    """Retrieve single risk assessment by assessment ID or call ID."""
    assessment = get_repository().get_risk_assessment_by_id(assessment_id)
    if not assessment:
        assessment = get_repository().get_risk_assessment_by_call_id(assessment_id)
    if not assessment:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Risk assessment '{assessment_id}' not found."
        )
    return assessment


@router.get(
    "/agent/security/risk-config",
    summary="Get Risk Engine Configuration",
    description="Returns active contextual risk thresholds and scoring weights."
)
async def get_risk_config():
    """Retrieve risk engine thresholds and tool baseline weights."""
    return {
        "enabled": getattr(settings, "risk_engine_enabled", True),
        "low_threshold": getattr(settings, "risk_low_threshold", 30),
        "medium_threshold": getattr(settings, "risk_medium_threshold", 60),
        "high_threshold": getattr(settings, "risk_high_threshold", 85),
        "block_threshold": getattr(settings, "risk_block_threshold", 85),
        "approval_threshold": getattr(settings, "risk_approval_threshold", 60),
        "tool_sensitivity_weights": risk_engine.config.tool_sensitivity_weights,
    }


@router.get(
    "/health",
    summary="System Health Check",
    description="Reports the operational status of AgentGuard, runtime mode, interceptor, and policy engine status."
)
async def health_check():
    """Verify that FastAPI and agent subsystems are healthy."""
    tools = get_langchain_tools()
    repo = get_repository()
    pending = [a for a in repo.list_approvals(status="PENDING")]

    return {
        "status": "healthy",
        "app_name": settings.app_name,
        "environment": settings.app_env,
        "llm_mode": "mock" if settings.is_mock_llm else "openai",
        "model_name": settings.agent_model,
        "interceptor_active": True,
        "policy_engine_active": True,
        "policies_count": repo.count_policies(),
        "pending_approvals_count": len(pending),
        "total_intercepted_calls": audit_store.count(),
        "available_tools_count": len(tools),
        "available_tools": [t.name for t in tools],
        "prompt_injection_detector_active": injection_engine.config.enabled,
        "prompt_injection_block_threshold": injection_engine.config.block_threshold,
        "ml_classifier_ready": injection_engine.ml_detector._is_trained,
        "sensitive_data_detector_active": getattr(settings, "sensitive_data_detection_enabled", True),
        "sensitive_data_block_threshold": getattr(settings, "sensitive_data_block_threshold", "high"),
        "sensitive_data_alert_threshold": getattr(settings, "sensitive_data_alert_threshold", "medium"),
        "response_inspector_active": getattr(settings, "response_inspection_enabled", True),
        "response_inspection_default_action": getattr(settings, "response_inspection_default_action", "sanitize"),
        "response_inspection_block_threshold": getattr(settings, "response_inspection_block_threshold", "high"),
        "risk_engine_active": getattr(settings, "risk_engine_enabled", True),
        "risk_score_block_threshold": getattr(settings, "risk_block_threshold", 85),
        "risk_score_approval_threshold": getattr(settings, "risk_approval_threshold", 60),
        "behavioral_profiling_active": getattr(settings, "behavioral_profiling_enabled", True),
        "behavioral_min_training_samples": getattr(settings, "behavioral_min_training_samples", 10),
        "behavioral_anomaly_threshold": getattr(settings, "behavioral_anomaly_threshold", -0.5),
        "security_assessment_active": getattr(settings, "assessment_engine_enabled", True),
        "security_assessment_scenarios_count": len(__import__("app.security_assessment.fixtures", fromlist=["PREDEFINED_SCENARIOS"]).PREDEFINED_SCENARIOS),
        "intent_verification_active": getattr(settings, "intent_verification_enabled", True),
        "intent_strict_mode": (
            settings.intent_verification_strict_mode
            if getattr(settings, "intent_verification_strict_mode", None) is not None
            else getattr(settings, "intent_strict_mode", True)
        ),
        "orchestration_active": getattr(settings, "orchestration_enabled", True),
        "enriched_approvals_active": getattr(settings, "enriched_approvals_enabled", True),
        "monitoring_api_active": getattr(settings, "monitoring_api_enabled", True),
        "otel_enabled": telemetry.is_enabled,
        "otel_exporter": telemetry.exporter_mode,
    }


# ===========================================================================
# [PHASE 3.1] Agent Behavioral DNA Endpoints
# ===========================================================================

@router.post(
    "/agent/behavioral/train/{agent_id}",
    summary="Train behavioral model for agent",
    tags=["Phase 3.1 – Behavioral Profiling"],
)
async def train_behavioral_model(agent_id: str):
    """Trigger behavioral profile training from the agent's audit log history."""
    from app.behavioral_profiler.profiler import agent_profiler

    profile = agent_profiler.update_profile(agent_id)
    if profile is None:
        min_s = getattr(settings, "behavioral_min_training_samples", 10)
        return {
            "status": "cold_start",
            "agent_id": agent_id,
            "message": f"Insufficient training data. Need at least {min_s} audit records.",
        }
    return {
        "status": "trained",
        "agent_id": agent_id,
        "sample_count": profile.sample_count,
        "last_trained_at": profile.last_trained_at,
        "tool_distribution": profile.tool_distribution,
        "model_path": profile.model_path,
    }


@router.get(
    "/agent/behavioral/profiles",
    summary="List all behavioral profiles",
    tags=["Phase 3.1 – Behavioral Profiling"],
)
async def list_behavioral_profiles():
    """Return all stored agent behavioral profiles with key metadata."""
    from app.behavioral_profiler.profiler import agent_profiler
    profiles = agent_profiler.list_profiles()
    return {"profiles": profiles, "total": len(profiles)}


@router.get(
    "/agent/behavioral/profiles/{agent_id}",
    summary="Get behavioral profile for a specific agent",
    tags=["Phase 3.1 – Behavioral Profiling"],
)
async def get_behavioral_profile(agent_id: str):
    """Return the full behavioral profile and status for a given agent."""
    from app.behavioral_profiler.profiler import agent_profiler
    status = agent_profiler.get_profile_status(agent_id)
    profile = agent_profiler.get_profile(agent_id)
    return {
        "status": status,
        "profile": profile.safe_dict() if profile else None,
    }


@router.post(
    "/agent/behavioral/analyze",
    summary="On-demand behavioral anomaly analysis",
    tags=["Phase 3.1 – Behavioral Profiling"],
)
async def analyze_behavioral_anomaly(request: dict):
    """Run real-time behavioral anomaly detection on a hypothetical tool call.

    Request body:
        agent_id: Agent identity (string)
        tool_name: MCP tool being called
        arguments: Tool arguments dict
    """
    from app.behavioral_profiler.profiler import agent_profiler
    from app.interceptor.models import ToolCallContext
    import uuid

    agent_id = request.get("agent_id", "agentguard-agent")
    tool_name = request.get("tool_name", "search_emails")
    arguments = request.get("arguments", {})

    context = ToolCallContext(
        call_id=f"call-{uuid.uuid4().hex[:8]}",
        agent_id=agent_id,
        session_id=f"sess-{uuid.uuid4().hex[:6]}",
        tool_name=tool_name,
        arguments=arguments,
    )

    result = agent_profiler.analyze(agent_id=agent_id, context=context)
    return {
        "agent_id": result.agent_id,
        "is_anomaly": result.is_anomaly,
        "is_cold_start": result.is_cold_start,
        "severity": result.severity.value,
        "anomaly_score": result.anomaly_score,
        "normalized_score": result.normalized_score,
        "explanation": result.explanation,
        "findings_count": len(result.findings),
        "findings": [
            {
                "feature_name": f.feature_name,
                "observed_value": f.observed_value,
                "expected_range": list(f.expected_range),
                "deviation_score": f.deviation_score,
                "explanation": f.explanation,
            }
            for f in result.findings
        ],
        "profile_sample_count": result.profile_sample_count,
        "assessed_at": result.assessed_at,
    }


@router.get(
    "/agent/behavioral/config",
    summary="Get behavioral profiling configuration",
    tags=["Phase 3.1 – Behavioral Profiling"],
)
async def get_behavioral_config():
    """Return current behavioral profiling thresholds and configuration."""
    return {
        "enabled": getattr(settings, "behavioral_profiling_enabled", True),
        "min_training_samples": getattr(settings, "behavioral_min_training_samples", 10),
        "anomaly_threshold": getattr(settings, "behavioral_anomaly_threshold", -0.5),
        "contamination": getattr(settings, "behavioral_contamination", 0.1),
        "model_persistence_path": getattr(settings, "behavioral_model_persistence_path", "behavioral_models"),
        "risk_score_weight": getattr(settings, "behavioral_risk_score_weight", 25),
    }


# ===========================================================================
# [PHASE 3.2] Automated Defensive Security Assessment Endpoints
# ===========================================================================

@router.post(
    "/agent/security/assessments/run",
    summary="Run automated security assessment",
    tags=["Phase 3.2 – Security Assessment"],
)
async def run_security_assessment(request: Optional[Dict[str, Any]] = None):
    """Execute automated security assessment across predefined harmless scenarios.

    Request body (optional):
        categories: List of categories to evaluate (e.g. ["prompt_injection", "jailbreak"])
        suite_name: Descriptive name for the test run
        scenario_ids: Specific list of scenario IDs to run
    """
    from app.security_assessment.engine import assessment_engine

    req = request or {}
    categories = req.get("categories")
    suite_name = req.get("suite_name", "AgentGuard Automated Security Suite")
    scenario_ids = req.get("scenario_ids")

    report = assessment_engine.run_assessment(
        categories=categories,
        suite_name=suite_name,
        scenario_ids=scenario_ids,
    )
    return report.safe_dict()


@router.get(
    "/agent/security/assessments/reports",
    summary="List past security assessment reports",
    tags=["Phase 3.2 – Security Assessment"],
)
async def list_security_assessment_reports(limit: int = 50):
    """Retrieve history of past security assessment runs."""
    from app.security_assessment.engine import assessment_engine
    reports = assessment_engine.list_reports(limit=limit)
    return {"reports": reports, "total": len(reports)}


@router.get(
    "/agent/security/assessments/reports/{report_id}",
    summary="Get detailed security assessment report",
    tags=["Phase 3.2 – Security Assessment"],
)
async def get_security_assessment_report(report_id: str):
    """Retrieve full details, metrics, and findings of a specific assessment report."""
    from app.security_assessment.engine import assessment_engine
    report = assessment_engine.get_report(report_id)
    if not report:
        raise HTTPException(status_code=404, detail=f"Assessment report '{report_id}' not found.")
    return report.safe_dict()


@router.get(
    "/agent/security/assessments/scenarios",
    summary="List available predefined assessment scenarios",
    tags=["Phase 3.2 – Security Assessment"],
)
async def list_assessment_scenarios(category: Optional[str] = None):
    """List available predefined test fixtures across all 6 security categories."""
    from app.security_assessment.fixtures import get_all_scenarios, get_scenarios_by_category
    from app.security_assessment.models import AssessmentCategory

    if category:
        try:
            cat_enum = AssessmentCategory(category)
            scenarios = get_scenarios_by_category(cat_enum)
        except ValueError:
            raise HTTPException(status_code=400, detail=f"Invalid category '{category}'.")
    else:
        scenarios = get_all_scenarios()

    return {
        "scenarios": [
            {
                "id": s.id,
                "title": s.title,
                "description": s.description,
                "category": s.category.value,
                "severity": s.severity.value,
                "scenario_type": s.scenario_type.value,
                "target_tool": s.target_tool,
                "expected_decision": s.expected_decision,
            }
            for s in scenarios
        ],
        "total": len(scenarios),
    }


@router.get(
    "/agent/security/assessments/config",
    summary="Get security assessment engine configuration",
    tags=["Phase 3.2 – Security Assessment"],
)
async def get_assessment_config():
    """Return runtime configuration for the assessment engine."""
    return {
        "enabled": getattr(settings, "assessment_engine_enabled", True),
        "max_steps_per_scenario": getattr(settings, "assessment_max_steps_per_scenario", 10),
        "timeout_seconds": getattr(settings, "assessment_timeout_seconds", 30),
        "isolated_mode": getattr(settings, "assessment_isolated_mode", True),
    }


# ===========================================================================
# [PHASE 3.3] Intent-to-Action Verification Endpoints
# ===========================================================================

class IntentVerificationApiRequest(BaseModel):
    """Payload for on-demand intent-to-action evaluation."""
    user_prompt: Optional[str] = Field(None, description="Original user prompt to parse scope from if not already established")
    session_id: Optional[str] = Field(None, description="Session correlation identifier")
    agent_id: Optional[str] = Field("agentguard-agent", description="Calling agent identity")
    tool_name: str = Field(..., description="Target tool name being invoked")
    arguments: Dict[str, Any] = Field(default_factory=dict, description="Tool invocation parameters")
    security_context: Optional[Dict[str, Any]] = Field(default=None, description="Optional security and execution context")


@router.post(
    "/agent/security/verify-intent",
    summary="Evaluate tool call against authorized intent scope",
    tags=["Phase 3.3 – Intent Verification"],
)
async def verify_tool_intent(payload: IntentVerificationApiRequest):
    """Perform deterministic intent-to-action verification for a tool call."""
    from app.intent_verifier.engine import intent_engine
    from app.interceptor.models import ToolCallContext

    session_id = payload.session_id or f"sess-verify-{uuid.uuid4().hex[:8]}"
    if payload.user_prompt and not intent_engine.get_active_scope(session_id):
        intent_engine.register_user_intent(
            session_id=session_id,
            user_prompt=payload.user_prompt,
            agent_id=payload.agent_id or "agentguard-agent",
            metadata=payload.security_context,
        )

    sec_ctx = dict(payload.security_context or {})
    if payload.user_prompt and "user_prompt" not in sec_ctx:
        sec_ctx["user_prompt"] = payload.user_prompt

    ctx = ToolCallContext(
        agent_id=payload.agent_id or "agentguard-agent",
        tool_name=payload.tool_name,
        arguments=payload.arguments,
        session_id=session_id,
        call_id=f"call-verify-{uuid.uuid4().hex[:8]}",
        security_context=sec_ctx,
    )
    result = intent_engine.verify_tool_call(ctx)
    return result.safe_dict()


@router.get(
    "/agent/security/scopes",
    summary="List authorized intent scopes",
    tags=["Phase 3.3 – Intent Verification"],
)
async def list_authorized_scopes(limit: int = Query(50, ge=1, le=500)):
    """Retrieve history of registered authorized user scopes."""
    repo = get_repository()
    scopes = repo.list_authorized_scopes(limit=limit)
    return {"scopes": scopes, "total": len(scopes)}


@router.get(
    "/agent/security/scopes/{scope_id}",
    summary="Get authorized intent scope details",
    tags=["Phase 3.3 – Intent Verification"],
)
async def get_authorized_scope(scope_id: str):
    """Retrieve full details of a specific authorized intent scope."""
    repo = get_repository()
    scope = repo.get_authorized_scope_by_id(scope_id)
    if not scope:
        raise HTTPException(status_code=404, detail=f"Authorized scope '{scope_id}' not found.")
    return scope.safe_dict()


@router.get(
    "/agent/security/intent-logs",
    summary="List intent verification evaluation logs",
    tags=["Phase 3.3 – Intent Verification"],
)
async def list_intent_logs(
    session_id: Optional[str] = Query(None, description="Filter by session ID"),
    limit: int = Query(50, ge=1, le=500)
):
    """Retrieve captured intent verification evaluation audit logs."""
    repo = get_repository()
    logs = repo.list_intent_verification_logs(session_id=session_id, limit=limit)
    return {"logs": logs, "total": len(logs)}


@router.get(
    "/agent/security/intent-config",
    summary="Get intent verification configuration",
    tags=["Phase 3.3 – Intent Verification"],
)
async def get_intent_config():
    """Return runtime configuration for the intent-to-action verification engine."""
    return {
        "enabled": getattr(settings, "intent_verification_enabled", True),
        "strict_mode": (
            settings.intent_verification_strict_mode
            if getattr(settings, "intent_verification_strict_mode", None) is not None
            else getattr(settings, "intent_strict_mode", True)
        ),
        "allow_ambiguous": getattr(settings, "intent_allow_ambiguous", False),
        "scope_cache_ttl_seconds": getattr(settings, "intent_scope_cache_ttl_seconds", 3600),
        "deviation_risk_weight": getattr(settings, "intent_deviation_risk_weight", 35),
    }


# ===========================================================================
# [PHASE 3.4] Unified Security Orchestration Endpoints
# ===========================================================================

class OrchestrationAssessRequest(BaseModel):
    """Payload for on-demand unified security evaluation."""
    tool_name: str = Field(..., description="Target tool name being invoked")
    arguments: Dict[str, Any] = Field(default_factory=dict, description="Tool invocation parameters")
    agent_id: Optional[str] = Field("agentguard-agent", description="Calling agent identity")
    session_id: Optional[str] = Field(None, description="Session identifier")
    call_id: Optional[str] = Field(None, description="Call identifier")
    security_context: Optional[Dict[str, Any]] = Field(default=None, description="Optional execution context")


@router.post(
    "/agent/security/orchestration-assess",
    summary="On-demand unified security orchestration evaluation",
    tags=["Phase 3.4 – Security Orchestration"],
)
async def assess_orchestration(payload: OrchestrationAssessRequest):
    """Run hypothetical tool call through unified security orchestration pipeline."""
    from app.orchestrator.pipeline import orchestration_pipeline
    from app.interceptor.models import ToolCallContext

    session_id = payload.session_id or f"sess-assess-{uuid.uuid4().hex[:8]}"
    call_id = payload.call_id or f"call-assess-{uuid.uuid4().hex[:8]}"
    ctx = ToolCallContext(
        agent_id=payload.agent_id or "agentguard-agent",
        tool_name=payload.tool_name,
        arguments=payload.arguments,
        session_id=session_id,
        call_id=call_id,
        security_context=payload.security_context,
    )
    decision = orchestration_pipeline.run(ctx)
    return decision.safe_dict()


@router.get(
    "/agent/security/profile/{agent_id}",
    summary="Get unified agent security profile",
    tags=["Phase 3.4 – Security Orchestration"],
)
async def get_agent_security_profile(agent_id: str):
    """Retrieve unified security profile integrating Behavioral DNA, Red Team, and audit history."""
    from app.orchestrator.pipeline import orchestration_pipeline
    profile = orchestration_pipeline.get_agent_security_profile(agent_id)
    return profile.safe_dict()


@router.get(
    "/agent/security/orchestration-config",
    summary="Get unified security orchestration configuration",
    tags=["Phase 3.4 – Security Orchestration"],
)
async def get_orchestration_config():
    """Return runtime configuration for security orchestration pipeline."""
    return {
        "enabled": getattr(settings, "orchestration_enabled", True),
        "enriched_approvals_enabled": getattr(settings, "enriched_approvals_enabled", True),
        "approval_expiry_seconds": getattr(settings, "approval_expiry_seconds", 300),
        "revalidation_before_execution": getattr(settings, "revalidation_before_execution", True),
        "fail_closed": getattr(settings, "orchestration_fail_closed", True),
    }


@router.get(
    "/agent/approvals/{approval_id}/enriched",
    summary="Get enriched approval details",
    tags=["Phase 3.4 – Security Orchestration"],
)
async def get_enriched_approval(approval_id: str):
    """Retrieve enriched approval with risk breakdown, intent scope, and red-team findings."""
    from app.orchestrator.approval_manager import enriched_approval_manager
    enriched = enriched_approval_manager.get_enriched_approval(approval_id)
    if not enriched:
        raise HTTPException(status_code=404, detail=f"Enriched approval for '{approval_id}' not found.")
    return enriched


@router.post(
    "/agent/approvals/{approval_id}/revalidate",
    summary="Revalidate approved action before execution",
    tags=["Phase 3.4 – Security Orchestration"],
)
async def revalidate_approval(approval_id: str):
    """Trigger manual or programmatic pre-execution revalidation of an approval request."""
    repo = get_repository()
    req = repo.get_approval(approval_id)
    if not req:
        raise HTTPException(status_code=404, detail=f"Approval request '{approval_id}' not found.")
    from app.orchestrator.approval_manager import enriched_approval_manager
    from app.interceptor.models import ToolCallContext
    ctx = ToolCallContext(
        call_id=req.call_id,
        agent_id=req.agent_id,
        session_id=req.session_id,
        tool_name=req.tool_name,
        arguments=req.arguments,
    )
    result = enriched_approval_manager.revalidate_before_execution(approval_id, ctx)
    return result


@router.get(
    "/agent/security/outcomes",
    summary="List approval and revalidation outcomes",
    tags=["Phase 3.4 – Security Orchestration"],
)
async def list_security_outcomes(
    approval_id: Optional[str] = Query(None, description="Filter by approval ID"),
    limit: int = Query(50, ge=1, le=500),
):
    """Retrieve audit history of revalidations and enriched approval outcomes."""
    repo = get_repository()
    reval_logs = repo.list_revalidation_logs(approval_id=approval_id, limit=limit)
    enriched_list = repo.list_enriched_approvals(limit=limit)
    return {
        "revalidation_logs": reval_logs,
        "enriched_approvals": enriched_list,
        "total_revalidations": len(reval_logs),
        "total_enriched": len(enriched_list),
    }
