"""LangGraph state representation for AgentGuard."""

from typing import Annotated, Sequence, Optional, Dict, Any
from typing_extensions import TypedDict
from langchain_core.messages import BaseMessage
from langgraph.graph.message import add_messages


class AgentState(TypedDict):
    """The central state of the LangGraph agent workflow.

    Attributes:
        messages: Sequence of chat messages appended incrementally.
        security_context: Modular metadata dictionary ready for Phase 1.2
                          security policies and interception attributes.
    """
    messages: Annotated[Sequence[BaseMessage], add_messages]
    security_context: Optional[Dict[str, Any]]
