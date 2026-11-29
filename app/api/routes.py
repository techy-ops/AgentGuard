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
    logger.info("Received /agent/run request from agent '%s': '%s'", agent_id, payload.prompt)

    try:
        result = await run_agent(
            prompt=payload.prompt,
            agent_id=agent_id,
            session_id=payload.session_id,
            security_context=payload.security_context
        )
        elapsed_ms = round((time.perf_counter() - start_time) * 1000, 2)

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
            execution_time_ms=elapsed_ms
        )
    except Exception as exc:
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
        updated = repo.review_approval(
            approval_id=approval_id,
            status=new_status,
            reviewer_id=payload.reviewer_id.strip(),
            comment=payload.comment
        )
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
        "available_tools": [t.name for t in tools]
    }
