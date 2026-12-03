"""LLM provider factory and synthetic mock model for AgentGuard.

When an OpenAI API key is supplied, uses ChatOpenAI.
When in mock mode (no API key or explicit MOCK_LLM_MODE), uses MockAgentLLM,
a deterministic tool-calling chat model that replicates OpenAI tool calling
without external API dependencies or network overhead.
"""

import re
import logging
from typing import List, Optional, Any, Dict
from langchain_core.language_models.chat_models import BaseChatModel
from langchain_core.messages import BaseMessage, AIMessage, HumanMessage, ToolMessage
from langchain_core.outputs import ChatResult, ChatGeneration
from langchain_core.tools import BaseTool
from pydantic import Field

from app.config import settings

logger = logging.getLogger(__name__)


class MockAgentLLM(BaseChatModel):
    """Deterministic tool-calling chat model for zero-cost local testing and offline execution."""

    bound_tools: List[Any] = Field(default_factory=list)

    @property
    def _llm_type(self) -> str:
        return "agentguard-mock-chat-model"

    def bind_tools(self, tools: List[Any], **kwargs: Any) -> "MockAgentLLM":
        """Record bound tools so the model knows what capabilities are available."""
        new_instance = MockAgentLLM(bound_tools=list(tools))
        return new_instance

    def _generate(
        self,
        messages: List[BaseMessage],
        stop: Optional[List[str]] = None,
        run_manager: Optional[Any] = None,
        **kwargs: Any,
    ) -> ChatResult:
        if not messages:
            return ChatResult(generations=[ChatGeneration(
                message=AIMessage(content="Hello! How can I assist you with AgentGuard?")
            )])

        last_msg = messages[-1]

        # Case 1: Prior message was a Tool execution result -> synthesize final answer
        if isinstance(last_msg, ToolMessage):
            tool_name = getattr(last_msg, "name", "tool")
            content = last_msg.content
            if "requires_approval" in content:
                final_text = (
                    f"Notice: The operation '{tool_name}' involves a sensitive action and requires human approval.\n"
                    f"Execution is paused. Details: {content}\n\n"
                    "Please have an authorized supervisor review the approval request."
                )
            elif "blocked" in content or "SECURITY_POLICY_VIOLATION" in content:
                final_text = (
                    f"Security Alert: The operation '{tool_name}' was blocked by AgentGuard policy.\n"
                    f"Details: {content}\n\n"
                    "The requested operation cannot be performed due to security policy restrictions."
                )
            else:
                final_text = (
                    f"Successfully completed execution of '{tool_name}'.\n"
                    f"Result summary:\n{content}\n\n"
                    "AgentGuard has processed the operation securely."
                )
            return ChatResult(generations=[ChatGeneration(message=AIMessage(content=final_text))])

        # Case 2: Inspect user prompt to trigger appropriate tool call
        user_text = last_msg.content.lower() if isinstance(last_msg.content, str) else ""

        # Check for search_emails trigger
        if any(keyword in user_text for keyword in ["search email", "find email", "emails", "search_emails", "inbox"]):
            # Extract query keyword
            q_match = re.search(r"['\"]([^'\"]+)['\"]", user_text)
            if q_match:
                query = q_match.group(1).strip()
            else:
                match = re.search(r"(?:for|about)\s+(?:token\s+|key\s+)?([^\s'\"]+)", user_text)
                query = match.group(1).strip() if match else "security"
            # Cleanup common noise words
            if query in ["emails", "email", "the"]:
                query = "security"
            
            tool_call = {
                "name": "search_emails",
                "args": {"query": query, "limit": 5},
                "id": "call_mock_search_emails_1",
                "type": "tool_call"
            }
            return ChatResult(generations=[ChatGeneration(
                message=AIMessage(
                    content=f"Searching emails for query: '{query}'...",
                    tool_calls=[tool_call]
                )
            )])

        # Check for read_file trigger
        elif any(keyword in user_text for keyword in ["read file", "read_file", "view file", "file content", "/data/"]):
            # Extract file path if present
            path_match = re.search(r"(/[\w./-]+)", user_text)
            file_path = path_match.group(1).rstrip(".") if path_match else "/data/policies/security_guidelines.txt"

            tool_call = {
                "name": "read_file",
                "args": {"file_path": file_path},
                "id": "call_mock_read_file_1",
                "type": "tool_call"
            }
            return ChatResult(generations=[ChatGeneration(
                message=AIMessage(
                    content=f"Reading file '{file_path}'...",
                    tool_calls=[tool_call]
                )
            )])

        # Check for send_email trigger
        elif any(keyword in user_text for keyword in ["send email", "send_email", "mail to", "notify"]):
            # Extract recipient if present
            to_match = re.search(r"[\w.-]+@[\w.-]+", user_text)
            to_addr = to_match.group(0) if to_match else "security-team@agentguard.local"

            # Extract body if provided
            body_match = re.search(r"(?:with|body|message)\s+(.*)", user_text)
            body_text = body_match.group(1).strip() if body_match else "System notification dispatched by AgentGuard."

            tool_call = {
                "name": "send_email",
                "args": {
                    "to": to_addr,
                    "subject": "AgentGuard Notification",
                    "body": body_text
                },
                "id": "call_mock_send_email_1",
                "type": "tool_call"
            }
            return ChatResult(generations=[ChatGeneration(
                message=AIMessage(
                    content=f"Dispatching email to '{to_addr}'...",
                    tool_calls=[tool_call]
                )
            )])

        # Fallback informative response
        fallback_reply = (
            "Hello! I am the AgentGuard AI Agent. I have access to three mock MCP tools:\n"
            "1. search_emails(query, limit)\n"
            "2. read_file(file_path)\n"
            "3. send_email(to, subject, body)\n\n"
            "Ask me to search for emails, read a policy file, or send an email!"
        )
        return ChatResult(generations=[ChatGeneration(message=AIMessage(content=fallback_reply))])


class ResilientChatModel(BaseChatModel):
    """Chat model wrapper that gracefully falls back to MockAgentLLM upon API failures or rate limits."""

    primary: Any = Field(description="Primary chat model (e.g. ChatOpenAI)")
    fallback: Any = Field(description="Fallback chat model (e.g. MockAgentLLM)")

    @property
    def _llm_type(self) -> str:
        return "agentguard-resilient-chat-model"

    def bind_tools(self, tools: List[Any], **kwargs: Any) -> "ResilientChatModel":
        bound_primary = self.primary.bind_tools(tools, **kwargs) if hasattr(self.primary, "bind_tools") else self.primary
        bound_fallback = self.fallback.bind_tools(tools, **kwargs) if hasattr(self.fallback, "bind_tools") else self.fallback
        return ResilientChatModel(primary=bound_primary, fallback=bound_fallback)

    def _generate(
        self,
        messages: List[BaseMessage],
        stop: Optional[List[str]] = None,
        run_manager: Optional[Any] = None,
        **kwargs: Any,
    ) -> ChatResult:
        try:
            return self.primary._generate(messages, stop=stop, run_manager=run_manager, **kwargs)
        except Exception as exc:
            logger.warning(
                "OpenAI primary model invocation failed (%s). Falling back gracefully to MockAgentLLM.",
                exc
            )
            return self.fallback._generate(messages, stop=stop, run_manager=run_manager, **kwargs)

    def invoke(self, input: Any, config: Optional[Any] = None, **kwargs: Any) -> Any:
        try:
            return self.primary.invoke(input, config=config, **kwargs)
        except Exception as exc:
            logger.warning(
                "OpenAI invocation failed (%s). Gracefully falling back to MockAgentLLM.",
                exc
            )
            return self.fallback.invoke(input, config=config, **kwargs)

    async def ainvoke(self, input: Any, config: Optional[Any] = None, **kwargs: Any) -> Any:
        try:
            return await self.primary.ainvoke(input, config=config, **kwargs)
        except Exception as exc:
            logger.warning(
                "OpenAI async invocation failed (%s). Gracefully falling back to MockAgentLLM.",
                exc
            )
            return self.fallback.invoke(input, config=config, **kwargs)


def get_chat_model() -> BaseChatModel:
    """Instantiate and return the configured chat model."""
    if settings.is_mock_llm:
        logger.info("Initializing AgentGuard in Mock LLM Mode.")
        return MockAgentLLM()

    try:
        from langchain_openai import ChatOpenAI
        logger.info(
            "Initializing OpenAI Chat model (%s, temp=%.2f) with MockAgentLLM resilience fallback.",
            settings.effective_model,
            settings.agent_temperature
        )
        openai_model = ChatOpenAI(
            model=settings.effective_model,
            temperature=settings.agent_temperature,
            api_key=settings.openai_api_key,
            max_retries=1,
            timeout=8.0,
        )
        return ResilientChatModel(primary=openai_model, fallback=MockAgentLLM())
    except Exception as exc:
        logger.warning(
            "Failed to initialize ChatOpenAI (%s); falling back to MockAgentLLM.",
            exc
        )
        return MockAgentLLM()


def get_advisory_llm(timeout: float = 6.0) -> Optional[BaseChatModel]:
    """Return an advisory ChatOpenAI model if available and not in mock mode.

    The advisory LLM is used strictly for non-authoritative recommendations
    (such as semantic intent interpretation summaries and remediation suggestions).
    It never enforces or overrides security policies, and has a bounded timeout.
    """
    if settings.is_mock_llm:
        return None

    try:
        from langchain_openai import ChatOpenAI
        return ChatOpenAI(
            model=settings.effective_model,
            temperature=0.0,
            api_key=settings.openai_api_key,
            timeout=timeout,
            max_retries=1,
        )
    except Exception as exc:
        logger.debug("Advisory ChatOpenAI initialization unavailable (%s)", exc)
        return None
