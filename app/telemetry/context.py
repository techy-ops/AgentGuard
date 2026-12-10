"""Correlation and execution context propagation for AgentGuard Phase 4.3."""

import contextvars
import uuid
from contextlib import contextmanager
from typing import Iterator, Optional

from opentelemetry import trace

_correlation_id_var: contextvars.ContextVar[Optional[str]] = contextvars.ContextVar(
    "agentguard_correlation_id", default=None
)
_session_id_var: contextvars.ContextVar[Optional[str]] = contextvars.ContextVar(
    "agentguard_session_id", default=None
)
_agent_id_var: contextvars.ContextVar[Optional[str]] = contextvars.ContextVar(
    "agentguard_agent_id", default=None
)


def generate_correlation_id() -> str:
    """Generate a unique correlation ID for cross-layer tracing."""
    return f"corr-{uuid.uuid4().hex[:12]}"


def get_correlation_id() -> Optional[str]:
    """Return active correlation ID from contextvars, if set."""
    return _correlation_id_var.get()


def set_correlation_id(correlation_id: Optional[str]) -> contextvars.Token:
    """Bind correlation ID into the current async/thread context."""
    return _correlation_id_var.set(correlation_id)


def reset_correlation_id(token: contextvars.Token) -> None:
    """Restore previous correlation ID token."""
    _correlation_id_var.reset(token)


def get_active_session_id() -> Optional[str]:
    """Return active session ID from contextvars, if set."""
    return _session_id_var.get()


def get_active_agent_id() -> Optional[str]:
    """Return active agent ID from contextvars, if set."""
    return _agent_id_var.get()


def get_current_trace_id() -> Optional[str]:
    """Return active OpenTelemetry 32-char hex trace ID, or None if no valid span."""
    try:
        span = trace.get_current_span()
        ctx = span.get_span_context() if span else None
        if ctx and ctx.is_valid and ctx.trace_id:
            return format(ctx.trace_id, "032x")
    except Exception:
        pass
    return None


@contextmanager
def correlation_scope(
    correlation_id: Optional[str] = None,
    session_id: Optional[str] = None,
    agent_id: Optional[str] = None,
) -> Iterator[str]:
    """Context manager binding correlation_id, session_id, and agent_id safely."""
    effective_cid = correlation_id or get_correlation_id() or generate_correlation_id()
    tok_cid = _correlation_id_var.set(effective_cid)
    tok_sess = _session_id_var.set(session_id) if session_id is not None else None
    tok_agent = _agent_id_var.set(agent_id) if agent_id is not None else None
    try:
        yield effective_cid
    finally:
        if tok_agent is not None:
            _agent_id_var.reset(tok_agent)
        if tok_sess is not None:
            _session_id_var.reset(tok_sess)
        _correlation_id_var.reset(tok_cid)
