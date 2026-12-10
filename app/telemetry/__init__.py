"""AgentGuard OpenTelemetry observability and correlation package (Phase 4.3)."""

from app.telemetry.context import (
    correlation_scope,
    generate_correlation_id,
    get_active_agent_id,
    get_active_session_id,
    get_correlation_id,
    get_current_trace_id,
    reset_correlation_id,
    set_correlation_id,
)
from app.telemetry.otel import TelemetryManager, telemetry
from app.telemetry.sanitizer import safe_arg_keys, sanitize_attributes, sanitize_text

__all__ = [
    "TelemetryManager",
    "telemetry",
    "correlation_scope",
    "generate_correlation_id",
    "get_active_agent_id",
    "get_active_session_id",
    "get_correlation_id",
    "get_current_trace_id",
    "reset_correlation_id",
    "set_correlation_id",
    "safe_arg_keys",
    "sanitize_attributes",
    "sanitize_text",
]
