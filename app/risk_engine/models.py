"""Contextual Risk Scoring models (Phase 2.4).

Defines enums, contributing risk factors, evaluation schemas, and risk assessment structures.
"""

from enum import Enum
from typing import List, Optional, Dict, Any
from datetime import datetime, timezone
import uuid
from pydantic import BaseModel, Field


class RiskLevel(str, Enum):
    """Categorical risk severity based on numerical risk score (0-100)."""
    LOW = "LOW"            # 0 - 29: Negligible or low risk, proceed normally
    MEDIUM = "MEDIUM"      # 30 - 59: Moderate risk, proceed with telemetry/monitoring
    HIGH = "HIGH"          # 60 - 84: Elevated risk, mandates human approval
    CRITICAL = "CRITICAL"  # 85 - 100: Severe danger, immediate policy block


class RiskFactorCategory(str, Enum):
    """Classification of security risk factors contributing to overall risk."""
    TOOL_SENSITIVITY = "tool_sensitivity"
    ARGUMENT_RISK = "argument_risk"
    PROMPT_INJECTION = "prompt_injection"
    SENSITIVE_DATA = "sensitive_data"
    AGENT_TRUST = "agent_trust"
    POLICY_RESTRICTION = "policy_restriction"
    RESPONSE_INSPECTION = "response_inspection"
    EXECUTION_CONTEXT = "execution_context"
    BEHAVIORAL_ANOMALY = "behavioral_anomaly"  # [PHASE 3.1] Agent Behavioral DNA
    INTENT_DEVIATION = "intent_deviation"      # [PHASE 3.3] Intent-to-Action Verification


class RiskContributingFactor(BaseModel):
    """A granular security finding contributing a discrete delta to the risk score."""

    factor_id: str = Field(description="Unique identifier or pattern name of the factor.")
    category: RiskFactorCategory = Field(description="Category of the risk factor.")
    title: str = Field(description="Short human-readable title of the risk factor.")
    score_delta: int = Field(description="Score points contributed (e.g. +15, +30).")
    description: str = Field(description="Clear explanation of why this factor was triggered.")
    severity: Optional[str] = Field(default=None, description="Inherent severity (low, medium, high, critical).")
    evidence: Optional[str] = Field(default=None, description="Sanitized, non-sensitive evidence snippet.")

    def safe_dict(self) -> Dict[str, Any]:
        """Return dict representation safe for logging and client responses."""
        d = self.model_dump()
        if d.get("evidence") and len(d["evidence"]) > 80:
            d["evidence"] = d["evidence"][:77] + "..."
        return d


class RiskAssessment(BaseModel):
    """Comprehensive contextual risk evaluation for an agent tool interaction."""

    id: str = Field(default_factory=lambda: f"risk-{uuid.uuid4().hex[:8]}")
    call_id: str = Field(description="Correlation ID of the tool call.")
    agent_id: str = Field(description="Agent identity requesting the action.")
    session_id: Optional[str] = Field(default=None, description="Session identifier.")
    tool_name: str = Field(description="MCP tool requested.")
    risk_score: int = Field(ge=0, le=100, description="Numerical risk score between 0 and 100.")
    risk_level: RiskLevel = Field(description="Categorical risk level (LOW, MEDIUM, HIGH, CRITICAL).")
    decision: str = Field(description="Recommended or enforced decision: ALLOW, REQUIRE_APPROVAL, or BLOCK.")
    contributing_factors: List[RiskContributingFactor] = Field(
        default_factory=list,
        description="Itemized breakdown of contributing security factors."
    )
    explanation: str = Field(description="Detailed narrative explaining the calculated risk score.")
    assessed_at: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    metadata: Dict[str, Any] = Field(default_factory=dict, description="Additional context or telemetry.")

    def safe_dict(self) -> Dict[str, Any]:
        """Return non-leaking dictionary safe for audit storage and API responses."""
        return {
            "id": self.id,
            "call_id": self.call_id,
            "agent_id": self.agent_id,
            "session_id": self.session_id,
            "tool_name": self.tool_name,
            "risk_score": self.risk_score,
            "risk_level": self.risk_level.value,
            "decision": self.decision,
            "contributing_factors": [f.safe_dict() for f in self.contributing_factors],
            "explanation": self.explanation,
            "assessed_at": self.assessed_at,
            "metadata": self.metadata,
        }


class RiskEvaluationRequest(BaseModel):
    """Payload for invoking on-demand contextual risk evaluation."""

    agent_id: Optional[str] = Field(default="agentguard-agent", description="Agent ID.")
    session_id: Optional[str] = Field(default=None, description="Session ID.")
    tool_name: str = Field(..., description="Target tool name.")
    arguments: Dict[str, Any] = Field(default_factory=dict, description="Tool arguments.")
    security_context: Optional[Dict[str, Any]] = Field(default=None, description="Upstream security context.")
    response_text: Optional[str] = Field(default=None, description="Optional tool response to inspect.")


class RiskEngineConfig(BaseModel):
    """Runtime configuration for the Contextual Risk Scoring Engine."""

    enabled: bool = True
    low_threshold: int = 30
    medium_threshold: int = 60
    high_threshold: int = 85
    block_threshold: int = 85
    approval_threshold: int = 60
    tool_sensitivity_weights: Dict[str, int] = Field(
        default_factory=lambda: {
            "send_email": 25,
            "read_file": 15,
            "search_emails": 5,
        }
    )
