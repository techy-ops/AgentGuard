"""Policy hooks interface for the Security Interceptor.

Provides the foundational contract for Phase 1.3 Policy Engine integration
while maintaining a lightweight default pass-through for Phase 1.2.
"""

from abc import ABC, abstractmethod
from typing import Optional
from app.interceptor.models import ToolCallContext, InterceptionDecision, InterceptionStatus


class BasePolicy(ABC):
    """Abstract contract for security evaluation rules."""

    @abstractmethod
    def evaluate(self, context: ToolCallContext) -> InterceptionDecision:
        """Evaluate a tool call request before dispatch.

        Args:
            context: Captured metadata including agent_id, session_id, tool_name,
                     arguments, and timestamp.

        Returns:
            InterceptionDecision with status ALLOW, BLOCK, or ERROR.
        """
        pass


class DefaultAllowPolicy(BasePolicy):
    """Baseline policy permitting tool execution when no restrictive policies are present."""

    def evaluate(self, context: ToolCallContext) -> InterceptionDecision:
        return InterceptionDecision(
            status=InterceptionStatus.ALLOW,
            reason="Default policy: tool call authorized"
        )
