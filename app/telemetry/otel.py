"""OpenTelemetry tracer, meter, and exporter manager for AgentGuard (Phase 4.3).

Provides:
- Configurable OpenTelemetry traces and metrics (memory, console, otlp, none).
- Zero mandatory external services.
- Fail-safe span & metric recording (telemetry failures never bypass security).
- Automatic correlation ID propagation and secret sanitization.
"""

from collections import Counter
from contextlib import contextmanager
import logging
from threading import Lock
from typing import Any, Dict, Iterator, List, Optional

from opentelemetry import metrics, trace
from opentelemetry.sdk.metrics import MeterProvider
from opentelemetry.sdk.metrics.export import (
    ConsoleMetricExporter,
    InMemoryMetricReader,
    PeriodicExportingMetricReader,
)
from opentelemetry.sdk.resources import Resource
from opentelemetry.sdk.trace import ReadableSpan, TracerProvider
from opentelemetry.sdk.trace.export import (
    BatchSpanProcessor,
    ConsoleSpanExporter,
    SimpleSpanProcessor,
)
from opentelemetry.sdk.trace.export.in_memory_span_exporter import InMemorySpanExporter
from opentelemetry.trace import SpanKind, Status, StatusCode

from app.config import settings
from app.telemetry.context import get_correlation_id
from app.telemetry.sanitizer import sanitize_attributes, sanitize_text

logger = logging.getLogger("agentguard.telemetry")


class TelemetryManager:
    """Central fail-safe OpenTelemetry observability coordinator for AgentGuard."""

    def __init__(self) -> None:
        self._lock = Lock()
        self._span_exporter: Optional[InMemorySpanExporter] = None
        self._metric_reader: Optional[InMemoryMetricReader] = None
        self._tracer_provider: Optional[TracerProvider] = None
        self._meter_provider: Optional[MeterProvider] = None
        self._tracer = trace.get_tracer("agentguard")
        self._meter = metrics.get_meter("agentguard")
        self._active_exporter = "none"
        self._init_stats()
        self.configure()

    def _init_stats(self) -> None:
        self._sessions_total = 0
        self._tool_calls_total = 0
        self._blocked_calls_total = 0
        self._errors_total = 0
        self._decision_counts: Counter = Counter()
        self._approval_counts: Counter = Counter()
        self._risk_level_counts: Counter = Counter()
        self._tool_latencies_ms: List[float] = []
        self._risk_scores: List[int] = []

    def configure(
        self,
        enabled: Optional[bool] = None,
        service_name: Optional[str] = None,
        exporter: Optional[str] = None,
        otlp_endpoint: Optional[str] = None,
    ) -> None:
        """Initialize or reconfigure OpenTelemetry providers and instruments."""
        is_enabled = getattr(settings, "otel_enabled", True) if enabled is None else enabled
        svc_name = service_name or getattr(settings, "otel_service_name", "agentguard")
        exp_mode = (exporter or getattr(settings, "otel_exporter", "memory") or "memory").lower().strip()
        endpoint = otlp_endpoint or getattr(settings, "otel_otlp_endpoint", None)

        resource = Resource.create({"service.name": svc_name, "service.namespace": "agentguard"})

        if not is_enabled or exp_mode == "none":
            self._active_exporter = "none"
            self._span_exporter = None
            self._metric_reader = None
            self._tracer_provider = TracerProvider(resource=resource)
            self._meter_provider = MeterProvider(resource=resource)
            self._tracer = self._tracer_provider.get_tracer("agentguard")
            self._meter = self._meter_provider.get_meter("agentguard")
            self._create_instruments()
            return

        tracer_provider = TracerProvider(resource=resource)
        metric_readers: List[Any] = []

        # Always keep an in-memory span/metric reader when memory mode or fallback is used
        in_mem_spans = InMemorySpanExporter()
        in_mem_metrics = InMemoryMetricReader()
        metric_readers.append(in_mem_metrics)

        resolved_mode = exp_mode
        if exp_mode == "memory":
            tracer_provider.add_span_processor(SimpleSpanProcessor(in_mem_spans))
        elif exp_mode == "console":
            tracer_provider.add_span_processor(SimpleSpanProcessor(in_mem_spans))
            tracer_provider.add_span_processor(SimpleSpanProcessor(ConsoleSpanExporter()))
            metric_readers.append(
                PeriodicExportingMetricReader(ConsoleMetricExporter(), export_interval_millis=60000)
            )
        elif exp_mode == "otlp":
            tracer_provider.add_span_processor(SimpleSpanProcessor(in_mem_spans))
            otlp_ok = self._attach_otlp_exporters(tracer_provider, metric_readers, endpoint)
            if not otlp_ok:
                resolved_mode = "memory"
        else:
            logger.warning("Unknown OTEL_EXPORTER '%s'; defaulting to 'memory'.", exp_mode)
            tracer_provider.add_span_processor(SimpleSpanProcessor(in_mem_spans))
            resolved_mode = "memory"

        meter_provider = MeterProvider(resource=resource, metric_readers=metric_readers)

        self._span_exporter = in_mem_spans
        self._metric_reader = in_mem_metrics
        self._tracer_provider = tracer_provider
        self._meter_provider = meter_provider
        self._active_exporter = resolved_mode
        self._tracer = tracer_provider.get_tracer("agentguard")
        self._meter = meter_provider.get_meter("agentguard")
        self._create_instruments()

    def _attach_otlp_exporters(
        self,
        tracer_provider: TracerProvider,
        metric_readers: List[Any],
        endpoint: Optional[str],
    ) -> bool:
        """Lazily configure OTLP HTTP exporters if installed and endpoint provided."""
        try:
            from opentelemetry.exporter.otlp.proto.http.trace_exporter import OTLPSpanExporter
            from opentelemetry.exporter.otlp.proto.http.metric_exporter import OTLPMetricExporter

            span_kwargs: Dict[str, Any] = {}
            metric_kwargs: Dict[str, Any] = {}
            if endpoint:
                base = endpoint.rstrip("/")
                span_kwargs["endpoint"] = f"{base}/v1/traces"
                metric_kwargs["endpoint"] = f"{base}/v1/metrics"

            tracer_provider.add_span_processor(BatchSpanProcessor(OTLPSpanExporter(**span_kwargs)))
            metric_readers.append(
                PeriodicExportingMetricReader(OTLPMetricExporter(**metric_kwargs))
            )
            return True
        except Exception as exc:
            logger.warning(
                "OTLP exporter unavailable (%s); falling back to in-memory telemetry.",
                exc,
            )
            return False

    def _create_instruments(self) -> None:
        self._sessions_counter = self._meter.create_counter(
            name="agentguard.sessions.total",
            description="Total agent execution sessions",
        )
        self._tool_calls_counter = self._meter.create_counter(
            name="agentguard.tool_calls.total",
            description="Total intercepted tool calls",
        )
        self._blocked_calls_counter = self._meter.create_counter(
            name="agentguard.blocked_calls.total",
            description="Total blocked tool calls or prompts",
        )
        self._errors_counter = self._meter.create_counter(
            name="agentguard.errors.total",
            description="Total errors encountered across security or execution layers",
        )
        self._approvals_counter = self._meter.create_counter(
            name="agentguard.approvals.total",
            description="Approval lifecycle transitions",
        )
        self._risk_signals_counter = self._meter.create_counter(
            name="agentguard.risk_signals.total",
            description="Risk assessments grouped by risk level and decision",
        )
        self._tool_duration_hist = self._meter.create_histogram(
            name="agentguard.tool_call.duration_ms",
            unit="ms",
            description="Duration of intercepted tool execution in milliseconds",
        )
        self._security_eval_duration_hist = self._meter.create_histogram(
            name="agentguard.security_eval.duration_ms",
            unit="ms",
            description="Duration of security evaluation stage in milliseconds",
        )
        self._risk_score_hist = self._meter.create_histogram(
            name="agentguard.risk_score",
            description="Distribution of contextual risk scores (0-100)",
        )
        self._session_duration_hist = self._meter.create_histogram(
            name="agentguard.session.duration_ms",
            unit="ms",
            description="End-to-end agent session execution duration in milliseconds",
        )

    @property
    def is_enabled(self) -> bool:
        return getattr(settings, "otel_enabled", True) and self._active_exporter != "none"

    @property
    def exporter_mode(self) -> str:
        return self._active_exporter

    @contextmanager
    def span(
        self,
        name: str,
        attributes: Optional[Dict[str, Any]] = None,
        kind: SpanKind = SpanKind.INTERNAL,
        context: Optional[Any] = None,
    ) -> Iterator[Any]:
        """Start an OpenTelemetry span safely; telemetry errors never propagate."""
        if not self.is_enabled:
            yield None
            return

        span_cm = None
        active_span = None
        try:
            merged_attrs = dict(attributes or {})
            cid = get_correlation_id()
            if cid and "agentguard.correlation_id" not in merged_attrs:
                merged_attrs["agentguard.correlation_id"] = cid
            safe_attrs = sanitize_attributes(merged_attrs)
            span_cm = self._tracer.start_as_current_span(
                name,
                context=context,
                kind=kind,
                attributes=safe_attrs,
            )
            active_span = span_cm.__enter__()
        except Exception as exc:
            logger.debug("Telemetry span start failed for '%s': %s", name, exc)
            span_cm = None
            active_span = None

        try:
            yield active_span
        except Exception as user_exc:
            if active_span is not None:
                try:
                    safe_msg = sanitize_text(str(user_exc)) or "error"
                    active_span.set_status(Status(StatusCode.ERROR, safe_msg))
                    active_span.set_attribute("error.type", type(user_exc).__name__)
                    active_span.set_attribute("error.message", safe_msg)
                except Exception:
                    pass
            raise
        finally:
            if span_cm is not None:
                try:
                    span_cm.__exit__(None, None, None)
                except Exception as exc:
                    logger.debug("Telemetry span exit failed for '%s': %s", name, exc)

    def set_span_attributes(self, span: Any, attributes: Dict[str, Any]) -> None:
        """Safely attach sanitized attributes to a span."""
        if span is None or not self.is_enabled:
            return
        try:
            for k, v in sanitize_attributes(attributes).items():
                span.set_attribute(k, v)
        except Exception:
            pass

    def record_session(self, agent_id: str, status: str, duration_ms: float) -> None:
        if not self.is_enabled:
            return
        try:
            attrs = sanitize_attributes({"agent_id": agent_id, "status": status})
            self._sessions_counter.add(1, attrs)
            self._session_duration_hist.record(float(duration_ms), attrs)
            if status == "blocked":
                self._blocked_calls_counter.add(
                    1,
                    sanitize_attributes({
                        "tool_name": "__prompt__",
                        "reason_category": "prompt_injection",
                        "agent_id": agent_id,
                    }),
                )
            with self._lock:
                self._sessions_total += 1
                if status == "blocked":
                    self._blocked_calls_total += 1
        except Exception as exc:
            logger.debug("record_session telemetry skipped: %s", exc)

    def record_tool_call(
        self,
        tool_name: str,
        decision: str,
        execution_status: str,
        agent_id: str,
        duration_ms: float,
        risk_score: Optional[int] = None,
        risk_level: Optional[str] = None,
        reason_category: Optional[str] = None,
    ) -> None:
        if not self.is_enabled:
            return
        try:
            base_attrs = sanitize_attributes({
                "tool_name": tool_name,
                "decision": decision,
                "execution_status": execution_status,
                "agent_id": agent_id,
            })
            self._tool_calls_counter.add(1, base_attrs)
            self._tool_duration_hist.record(
                float(duration_ms),
                sanitize_attributes({"tool_name": tool_name, "decision": decision}),
            )
            if decision == "BLOCK":
                self._blocked_calls_counter.add(
                    1,
                    sanitize_attributes({
                        "tool_name": tool_name,
                        "reason_category": reason_category or "policy",
                        "agent_id": agent_id,
                    }),
                )
            if execution_status in ("ERROR", "FAILED"):
                self._errors_counter.add(
                    1,
                    sanitize_attributes({"component": "tool_execution", "tool_name": tool_name}),
                )
            if risk_score is not None:
                lvl = (risk_level or "LOW").upper()
                self._risk_signals_counter.add(
                    1,
                    sanitize_attributes({
                        "risk_level": lvl,
                        "decision": decision,
                        "tool_name": tool_name,
                    }),
                )
                self._risk_score_hist.record(
                    float(risk_score),
                    sanitize_attributes({"risk_level": lvl, "tool_name": tool_name}),
                )
            with self._lock:
                self._tool_calls_total += 1
                self._decision_counts[decision] += 1
                if decision == "BLOCK":
                    self._blocked_calls_total += 1
                if execution_status in ("ERROR", "FAILED"):
                    self._errors_total += 1
                self._tool_latencies_ms.append(float(duration_ms))
                if len(self._tool_latencies_ms) > 1000:
                    self._tool_latencies_ms = self._tool_latencies_ms[-1000:]
                if risk_score is not None:
                    self._risk_scores.append(int(risk_score))
                    if len(self._risk_scores) > 1000:
                        self._risk_scores = self._risk_scores[-1000:]
                    self._risk_level_counts[(risk_level or "LOW").upper()] += 1
        except Exception as exc:
            logger.debug("record_tool_call telemetry skipped: %s", exc)

    def record_security_eval(self, stage: str, duration_ms: float, outcome: str) -> None:
        if not self.is_enabled:
            return
        try:
            self._security_eval_duration_hist.record(
                float(duration_ms),
                sanitize_attributes({"stage": stage, "outcome": outcome}),
            )
        except Exception:
            pass

    def record_approval_event(self, action: str, status: str, tool_name: str) -> None:
        if not self.is_enabled:
            return
        try:
            self._approvals_counter.add(
                1,
                sanitize_attributes({"action": action, "status": status, "tool_name": tool_name}),
            )
            with self._lock:
                self._approval_counts[f"{action}:{status}"] += 1
        except Exception:
            pass

    def record_error(self, component: str, tool_name: str = "") -> None:
        if not self.is_enabled:
            return
        try:
            self._errors_counter.add(
                1,
                sanitize_attributes({"component": component, "tool_name": tool_name or "none"}),
            )
            with self._lock:
                self._errors_total += 1
        except Exception:
            pass

    def get_finished_spans(
        self,
        limit: int = 50,
        correlation_id: Optional[str] = None,
        session_id: Optional[str] = None,
        trace_id: Optional[str] = None,
    ) -> List[Dict[str, Any]]:
        """Return sanitized serialized spans from the in-memory exporter."""
        if not self._span_exporter:
            return []
        try:
            spans: List[ReadableSpan] = list(self._span_exporter.get_finished_spans())
        except Exception:
            return []

        results: List[Dict[str, Any]] = []
        for sp in reversed(spans):
            attrs = dict(sp.attributes or {})
            sp_trace_id = format(sp.context.trace_id, "032x") if sp.context else None
            sp_span_id = format(sp.context.span_id, "016x") if sp.context else None
            parent_span_id = format(sp.parent.span_id, "016x") if sp.parent else None

            if correlation_id and attrs.get("agentguard.correlation_id") != correlation_id:
                continue
            if session_id and attrs.get("agentguard.session_id") != session_id:
                continue
            if trace_id and sp_trace_id != trace_id:
                continue

            duration_ms = 0.0
            if sp.start_time and sp.end_time and sp.end_time >= sp.start_time:
                duration_ms = round((sp.end_time - sp.start_time) / 1_000_000.0, 3)

            results.append({
                "name": sp.name,
                "trace_id": sp_trace_id,
                "span_id": sp_span_id,
                "parent_span_id": parent_span_id,
                "status": sp.status.status_code.name if sp.status else "UNSET",
                "duration_ms": duration_ms,
                "attributes": sanitize_attributes(attrs),
            })
            if len(results) >= limit:
                break
        return results

    def get_metrics_summary(self) -> Dict[str, Any]:
        """Return aggregated runtime telemetry metrics snapshot."""
        with self._lock:
            latencies = list(self._tool_latencies_ms)
            scores = list(self._risk_scores)
            avg_lat = round(sum(latencies) / len(latencies), 2) if latencies else None
            max_lat = round(max(latencies), 2) if latencies else None
            avg_risk = round(sum(scores) / len(scores), 2) if scores else None

            return {
                "enabled": self.is_enabled,
                "exporter": self._active_exporter,
                "sessions_total": self._sessions_total,
                "tool_calls_total": self._tool_calls_total,
                "blocked_calls_total": self._blocked_calls_total,
                "errors_total": self._errors_total,
                "decisions": dict(self._decision_counts),
                "approvals": dict(self._approval_counts),
                "risk_levels": dict(self._risk_level_counts),
                "avg_tool_latency_ms": avg_lat,
                "max_tool_latency_ms": max_lat,
                "avg_risk_score": avg_risk,
                "captured_spans_count": len(self._span_exporter.get_finished_spans())
                if self._span_exporter
                else 0,
            }

    def clear(self) -> None:
        """Reset recorded in-memory telemetry (for test isolation)."""
        with self._lock:
            self._init_stats()
        if self._span_exporter:
            try:
                self._span_exporter.clear()
            except Exception:
                pass


# Global singleton telemetry manager
telemetry = TelemetryManager()
