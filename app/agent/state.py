"""LangGraph state representation for AgentGuard."""

from typing import Annotated, Sequence, Optional, Dict, Any
from typing_extensions import NotRequired, TypedDict
from langchain_core.messages import BaseMessage
from langgraph.graph.message import add_messages


class AgentState(TypedDict):
    """The central state of the LangGraph agent workflow.

    Attributes:
        messages: Sequence of chat messages appended incrementally.
        agent_id: Identifier of the invoking AI agent.
        session_id: Active session or trace identifier.
        security_context: Security metadata and caller identity dictionary.
        correlation_id: End-to-end correlation ID for traces and audit logs.
    """
    messages: Annotated[Sequence[BaseMessage], add_messages]
    agent_id: str
    session_id: str
    security_context: Optional[Dict[str, Any]]
    correlation_id: NotRequired[Optional[str]]
