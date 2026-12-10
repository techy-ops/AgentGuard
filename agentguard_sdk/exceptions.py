"""Typed exceptions for the AgentGuard Python SDK."""

from typing import Optional


class AgentGuardError(Exception):
    """Base exception for all AgentGuard SDK errors."""

    def __init__(
        self,
        message: str,
        *,
        status_code: Optional[int] = None,
        correlation_id: Optional[str] = None,
        trace_id: Optional[str] = None,
    ) -> None:
        super().__init__(message)
        self.message = message
        self.status_code = status_code
        self.correlation_id = correlation_id
        self.trace_id = trace_id


class AgentGuardConnectionError(AgentGuardError):
    """Raised when the AgentGuard gateway cannot be reached or times out."""


class AgentGuardAuthError(AgentGuardError):
    """Raised on HTTP 401 or 403 authentication/authorization failures."""


class AgentGuardValidationError(AgentGuardError):
    """Raised on HTTP 422 request or query validation failures."""


class AgentGuardNotFoundError(AgentGuardError):
    """Raised on HTTP 404 when a requested resource does not exist."""


class AgentGuardAPIError(AgentGuardError):
    """Raised for unexpected non-2xx responses from the AgentGuard gateway."""


class AgentGuardBlockedError(AgentGuardError):
    """Raised when AgentGuard blocks a prompt or action and raise_on_block=True."""

    def __init__(
        self,
        message: str,
        *,
        reason: Optional[str] = None,
        correlation_id: Optional[str] = None,
        trace_id: Optional[str] = None,
    ) -> None:
        super().__init__(
            message,
            status_code=200,
            correlation_id=correlation_id,
            trace_id=trace_id,
        )
        self.reason = reason or message
