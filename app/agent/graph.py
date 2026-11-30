"""LangGraph agent workflow for AgentGuard.

Implements the ReAct cycle:
START -> agent node -> conditional edge (tool calls? -> tools node -> agent node) -> END

In Phase 1.2, every tool execution routes through the Security Interception Layer,
carrying agent_id, session_id, tool_name, arguments, and timestamp.
"""

import json
import uuid
import logging
from typing import Dict, Any, List, Optional, Literal
from langchain_core.messages import BaseMessage, HumanMessage, ToolMessage, AIMessage
from langgraph.graph import StateGraph, START, END

from app.agent.state import AgentState
from app.agent.adapter import get_langchain_tools, invoke_tool
from app.agent.llm import get_chat_model

logger = logging.getLogger(__name__)


def create_agent_graph():
    """Build and compile the LangGraph agent state graph."""
    tools = get_langchain_tools()
    llm = get_chat_model()
    model_with_tools = llm.bind_tools(tools)

    def call_agent_node(state: AgentState) -> Dict[str, Any]:
        """Agent node: passes current messages to LLM with bound tools."""
        logger.debug("Entering agent node with %d messages", len(state["messages"]))
        response = model_with_tools.invoke(state["messages"])
        return {"messages": [response]}

    def call_tools_node(state: AgentState) -> Dict[str, Any]:
        """Tools node: executes pending tool calls through the Security Interceptor gateway."""
        last_message = state["messages"][-1]
        tool_messages: List[ToolMessage] = []

        agent_id = state.get("agent_id", "agentguard-agent")
        session_id = state.get("session_id", "sess-default")
        security_ctx = state.get("security_context")

        if not hasattr(last_message, "tool_calls") or not last_message.tool_calls:
            logger.warning("Tools node called but no tool_calls present on last message")
            return {"messages": []}

        for call in last_message.tool_calls:
            call_id = call.get("id", f"call-{uuid.uuid4().hex[:8]}")
            tool_name = call.get("name", "")
            tool_args = call.get("args", {})

            logger.info("Routing tool '%s' (call_id=%s) through Interceptor", tool_name, call_id)

            result_str = invoke_tool(
                tool_name=tool_name,
                arguments=tool_args,
                context=security_ctx,
                agent_id=agent_id,
                session_id=session_id,
                call_id=call_id
            )

            tool_messages.append(
                ToolMessage(
                    content=result_str,
                    name=tool_name,
                    tool_call_id=call_id
                )
            )

        return {"messages": tool_messages}

    def should_continue(state: AgentState) -> Literal["tools", "__end__"]:
        """Determine whether to route to tools execution or terminate at END."""
        last_message = state["messages"][-1]
        if hasattr(last_message, "tool_calls") and last_message.tool_calls:
            logger.debug("Routing to 'tools' node (%d tool calls)", len(last_message.tool_calls))
            return "tools"
        logger.debug("No tool calls, routing to END")
        return END

    # Construct the graph
    workflow = StateGraph(AgentState)
    workflow.add_node("agent", call_agent_node)
    workflow.add_node("tools", call_tools_node)

    workflow.add_edge(START, "agent")
    workflow.add_conditional_edges("agent", should_continue, ["tools", END])
    workflow.add_edge("tools", "agent")

    return workflow.compile()


# Compile global agent application instance
agent_app = create_agent_graph()


def parse_message_for_response(msg: BaseMessage) -> Dict[str, Any]:
    """Helper to convert a LangChain message into a serializable dict."""
    tool_calls = []
    if hasattr(msg, "tool_calls") and msg.tool_calls:
        tool_calls = msg.tool_calls

    return {
        "type": msg.type,
        "content": msg.content,
        "tool_calls": tool_calls,
        "name": getattr(msg, "name", None),
        "id": getattr(msg, "id", None)
    }


async def run_agent(
    prompt: str,
    agent_id: str = "agentguard-agent",
    session_id: Optional[str] = None,
    security_context: Optional[Dict[str, Any]] = None
) -> Dict[str, Any]:
    """Execute the LangGraph agent for a user prompt and return structured execution summary."""
    active_session_id = session_id or f"sess-{uuid.uuid4().hex[:8]}"

    sec_ctx = dict(security_context or {})
    sec_ctx["user_prompt"] = prompt

    from app.config import settings
    if getattr(settings, "intent_verification_enabled", True):
        try:
            from app.intent_verifier.engine import intent_engine
            if not intent_engine.get_active_scope(active_session_id):
                intent_engine.register_user_intent(
                    session_id=active_session_id,
                    user_prompt=prompt,
                    agent_id=agent_id,
                    metadata=sec_ctx,
                )
        except Exception as exc:
            logger.warning("Error registering user intent in run_agent: %s", exc)

    initial_state: AgentState = {
        "messages": [HumanMessage(content=prompt)],
        "agent_id": agent_id,
        "session_id": active_session_id,
        "security_context": sec_ctx
    }

    final_state = await agent_app.ainvoke(initial_state)
    messages = final_state["messages"]

    # Extract executed tool calls and results
    tools_executed = []
    for msg in messages:
        if isinstance(msg, ToolMessage):
            tools_executed.append({
                "tool_name": getattr(msg, "name", "unknown"),
                "tool_call_id": getattr(msg, "tool_call_id", None),
                "output": msg.content
            })

    # The last message is the agent's synthesized response
    final_response = messages[-1].content if messages else ""

    return {
        "status": "success",
        "agent_id": agent_id,
        "session_id": active_session_id,
        "prompt": prompt,
        "response": final_response,
        "tools_executed": tools_executed,
        "total_messages": len(messages),
        "messages": [parse_message_for_response(m) for m in messages]
    }
