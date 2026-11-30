"""Unified Security Orchestration models for AgentGuard Phase 3.4.

Defines models for unified security signals, orchestration decisions,
enriched approval requests, and agent security profiles.
"""

from enum import Enum
from typing import Dict, Any, Optional, List
from datetime import datetime, timezone
import uuid

from pydantic import BaseModel, Field


class SignalSource(str, Enum):
    """Security module that produced a signal."""
    PROMPT_INJECTION = "PROMPT_INJECTION"
    SENSITIVE_DATA = "SENSITIVE_DATA"
    INTENT_VERIFICATION = "INTENT_VERIFICATION"
    BEHAVIORAL_ANOMALY = "BEHAVIORAL_ANOMALY"
    RESPONSE_INSPECTION = "RESPONSE_INSPECTION"
    POLICY_ENGINE = "POLICY_ENGINE"
    RISK_ENGINE = "RISK_ENGINE"
    RED_TEAM = "RED_TEAM"


class SignalSeverity(str, Enum):
    """Severity of an individual security signal."""
    INFO = "INFO"
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


class SecuritySignal(BaseModel):
    """An individual security finding from one module."""

    source: SignalSource = Field(...)
    severity: SignalSeverity = Field(...)
    title: str = Field(...)
    description: str = Field(...)
    score_contribution: int = Field(default=0, ge=0, le=100)
    metadata: Dict[str, Any] = Field(default_factory=dict)

    def safe_dict(self) -> Dict[str, Any]:
        return {
            "source": self.source.value,
            "severity": self.severity.value,
            "title": self.title,
            "description": self.description,
            "score_contribution": self.score_contribution,
        }


class UnifiedSecuritySignal(BaseModel):
    """Aggregated security signals from all active modules for a single tool call."""

    id: str = Field(default_factory=lambda: f"uss-{uuid.uuid4().hex[:8]}")
    call_id: str = Field(...)
    agent_id: str = Field(...)
    session_id: str = Field(...)
    tool_name: str = Field(...)
    signals: List[SecuritySignal] = Field(default_factory=list)
    aggregated_score: int = Field(default=0, ge=0, le=100)
    assessed_at: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())

    def safe_dict(self) -> Dict[str, Any]:
        return {
            "id": self.id,
            "call_id": self.call_id,
            "agent_id": self.agent_id,
            "session_id": self.session_id,
            "tool_name": self.tool_name,
            "signals": [s.safe_dict() for s in self.signals],
            "aggregated_score": self.aggregated_score,
            "assessed_at": self.assessed_at,
        }


class OrchestrationDecision(BaseModel):
    """Final enforcement decision from the unified security orchestration pipeline."""

    id: str = Field(default_factory=lambda: f"orch-{uuid.uuid4().hex[:8]}")
    call_id: str = Field(...)
    agent_id: str = Field(...)
    session_id: str = Field(...)
    tool_name: str = Field(...)

    decision: str = Field(..., description="ALLOW, BLOCK, or REQUIRE_APPROVAL")
    reason: str = Field(...)
    risk_score: int = Field(default=0, ge=0, le=100)
    risk_level: str = Field(default="LOW")

    unified_signal: Optional[UnifiedSecuritySignal] = Field(default=None)
    blocking_signal: Optional[SecuritySignal] = Field(default=None)
    approval_id: Optional[str] = Field(default=None)

    pipeline_steps_completed: List[str] = Field(default_factory=list)
    decided_at: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())

    def safe_dict(self) -> Dict[str, Any]:
        return {
            "id": self.id,
            "call_id": self.call_id,
            "agent_id": self.agent_id,
            "session_id": self.session_id,
            "tool_name": self.tool_name,
            "decision": self.decision,
            "reason": self.reason,
            "risk_score": self.risk_score,
            "risk_level": self.risk_level,
            "blocking_signal": self.blocking_signal.safe_dict() if self.blocking_signal else None,
            "approval_id": self.approval_id,
            "pipeline_steps_completed": self.pipeline_steps_completed,
            "decided_at": self.decided_at,
        }


class AgentSecurityProfile(BaseModel):
    """Unified agent security profile combining behavioral DNA and red-team findings."""

    model_config = {"protected_namespaces": ()}

    agent_id: str = Field(...)
    sample_count: int = Field(default=0)
    last_trained_at: Optional[str] = Field(default=None)
    model_path: Optional[str] = Field(default=None)

    # Behavioral DNA summary
    behavioral_baseline_established: bool = Field(default=False)
    avg_anomaly_rate: float = Field(default=0.0)
    top_tools_used: List[str] = Field(default_factory=list)

    # Red-team assessment summary
    latest_assessment_id: Optional[str] = Field(default=None)
    latest_assessment_date: Optional[str] = Field(default=None)
    detection_rate: Optional[float] = Field(default=None)
    attack_success_rate: Optional[float] = Field(default=None)
    vulnerability_count: int = Field(default=0)
    critical_vulnerabilities: int = Field(default=0)

    # Policy summary
    total_tool_calls: int = Field(default=0)
    blocked_calls: int = Field(default=0)
    approved_calls: int = Field(default=0)
    approval_pending: int = Field(default=0)

    profile_generated_at: str = Field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat()
    )

    def safe_dict(self) -> Dict[str, Any]:
        return {
            "agent_id": self.agent_id,
            "sample_count": self.sample_count,
            "last_trained_at": self.last_trained_at,
            "behavioral_baseline_established": self.behavioral_baseline_established,
            "avg_anomaly_rate": self.avg_anomaly_rate,
            "top_tools_used": self.top_tools_used,
            "latest_assessment_id": self.latest_assessment_id,
            "latest_assessment_date": self.latest_assessment_date,
            "detection_rate": self.detection_rate,
            "attack_success_rate": self.attack_success_rate,
            "vulnerability_count": self.vulnerability_count,
            "critical_vulnerabilities": self.critical_vulnerabilities,
            "total_tool_calls": self.total_tool_calls,
            "blocked_calls": self.blocked_calls,
            "approved_calls": self.approved_calls,
            "approval_pending": self.approval_pending,
            "profile_generated_at": self.profile_generated_at,
        }
