"""Configuration for the AgentGuard Python SDK."""

import os
from typing import Dict, Optional
from pydantic import BaseModel, Field


class AgentGuardConfig(BaseModel):
    """Typed client configuration for connecting to an AgentGuard Gateway."""

    base_url: str = Field(
        default="http://127.0.0.1:8000",
        description="Base URL of the AgentGuard FastAPI gateway.",
    )
    api_key: Optional[str] = Field(
        default=None,
        description="Optional monitoring API key sent via X-API-Key header.",
    )
    agent_id: str = Field(
        default="agentguard-sdk-agent",
        description="Default agent identifier attached to requests.",
    )
    session_id: Optional[str] = Field(
        default=None,
        description="Optional default session ID for correlation across calls.",
    )
    correlation_id: Optional[str] = Field(
        default=None,
        description="Optional fixed correlation ID; auto-generated or inherited from context if omitted.",
    )
    timeout_seconds: float = Field(
        default=30.0,
        gt=0,
        description="HTTP request timeout in seconds.",
    )
    raise_on_block: bool = Field(
        default=False,
        description="When True, client.run() raises AgentGuardBlockedError if the gateway blocks the request.",
    )
    default_headers: Dict[str, str] = Field(
        default_factory=dict,
        description="Additional non-sensitive headers attached to every request.",
    )

    @classmethod
    def from_env(cls) -> "AgentGuardConfig":
        """Create configuration from AGENTGUARD_* environment variables."""
        return cls(
            base_url=os.getenv("AGENTGUARD_BASE_URL", "http://127.0.0.1:8000"),
            api_key=os.getenv("AGENTGUARD_API_KEY") or os.getenv("MONITORING_API_KEY") or None,
            agent_id=os.getenv("AGENTGUARD_AGENT_ID", "agentguard-sdk-agent"),
            session_id=os.getenv("AGENTGUARD_SESSION_ID") or None,
            timeout_seconds=float(os.getenv("AGENTGUARD_TIMEOUT", "30.0")),
            raise_on_block=os.getenv("AGENTGUARD_RAISE_ON_BLOCK", "false").lower() == "true",
        )
