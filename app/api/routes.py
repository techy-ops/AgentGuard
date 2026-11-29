"""FastAPI routes for AgentGuard.

Exposes:
- POST /agent/run: Execute the LangGraph agent with interception
- GET /agent/tools: List available MCP tools
- GET /agent/audit-logs: View intercepted tool call audit records
- GET /health: Health check and gateway status
"""

import time
import logging
from typing import Dict, Any, List, Optional
from fastapi import APIRouter, HTTPException, Query, status
from pydantic import BaseModel, Field

from app.agent.graph import run_agent
from app.agent.adapter import get_langchain_tools
from app.interceptor.audit import audit_store
from app.interceptor.models import AuditLogRecord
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
    description="Invokes the LangGraph agent, ensuring every tool call is routed through the Security Interceptor."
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
    return audit_store.get_records(
        session_id=session_id,
        agent_id=agent_id,
        tool_name=tool_name,
        limit=limit
    )


@router.get(
    "/health",
    summary="System Health Check",
    description="Reports the operational status of AgentGuard, runtime mode, and interceptor status."
)
async def health_check():
    """Verify that FastAPI and agent subsystems are healthy."""
    tools = get_langchain_tools()
    return {
        "status": "healthy",
        "app_name": settings.app_name,
        "environment": settings.app_env,
        "llm_mode": "mock" if settings.is_mock_llm else "openai",
        "model_name": settings.agent_model,
        "interceptor_active": True,
        "total_intercepted_calls": audit_store.count(),
        "available_tools_count": len(tools),
        "available_tools": [t.name for t in tools]
    }
