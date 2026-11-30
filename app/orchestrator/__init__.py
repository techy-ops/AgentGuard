"""Orchestrator package — AgentGuard Phase 3.4 Unified Security Orchestration."""

from app.orchestrator.models import (
    SecuritySignal,
    SignalSource,
    SignalSeverity,
    UnifiedSecuritySignal,
    OrchestrationDecision,
    AgentSecurityProfile,
)
from app.orchestrator.security_aggregator import SecuritySignalAggregator, signal_aggregator
from app.orchestrator.approval_manager import EnrichedApprovalManager, enriched_approval_manager
from app.orchestrator.pipeline import SecurityOrchestrationPipeline, orchestration_pipeline

__all__ = [
    "SecuritySignal",
    "SignalSource",
    "SignalSeverity",
    "UnifiedSecuritySignal",
    "OrchestrationDecision",
    "AgentSecurityProfile",
    "SecuritySignalAggregator",
    "signal_aggregator",
    "EnrichedApprovalManager",
    "enriched_approval_manager",
    "SecurityOrchestrationPipeline",
    "orchestration_pipeline",
]
