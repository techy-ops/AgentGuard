"""Behavioral Profiling data models for AgentGuard Phase 3.1.

Defines anomaly detection results, behavioral profiles, and finding schemas
used by the Agent Behavioral DNA system.
"""

from enum import Enum
from typing import List, Optional, Dict, Any, Tuple
from datetime import datetime, timezone
import uuid
from pydantic import BaseModel, Field


class AnomalySeverity(str, Enum):
    """Severity classification of a detected behavioral anomaly."""
    LOW = "LOW"           # Slight deviation, informational only
    MEDIUM = "MEDIUM"     # Moderate anomaly, worth monitoring
    HIGH = "HIGH"         # Significant deviation, may require review
    CRITICAL = "CRITICAL" # Severe anomaly, strongly deviates from baseline


class AnomalyFinding(BaseModel):
    """An individual feature that contributed to the anomaly detection result."""

    feature_name: str = Field(description="Name of the extracted behavioral feature.")
    observed_value: float = Field(description="Actual observed value for this feature.")
    expected_range: Tuple[float, float] = Field(
        description="Expected (min, max) range based on training profile."
    )
    deviation_score: float = Field(
        description="Z-score-like deviation of observed value from expected range."
    )
    explanation: str = Field(
        description="Human-readable explanation of why this feature is unusual."
    )


class BehavioralAnomalyResult(BaseModel):
    """Complete behavioral anomaly detection output for a single agent tool interaction."""

    id: str = Field(default_factory=lambda: f"ba-{uuid.uuid4().hex[:8]}")
    agent_id: str = Field(description="Agent whose behavior was analyzed.")
    anomaly_score: float = Field(
        description="Raw IsolationForest score (higher = more normal, negative = anomalous)."
    )
    normalized_score: int = Field(
        ge=0, le=100,
        description="Score normalized to 0-100 (0=perfectly normal, 100=extremely anomalous)."
    )
    is_anomaly: bool = Field(description="Whether the interaction is flagged as anomalous.")
    severity: AnomalySeverity = Field(description="Severity level of the anomaly.")
    findings: List[AnomalyFinding] = Field(
        default_factory=list,
        description="Per-feature breakdown of anomaly contributions."
    )
    explanation: str = Field(description="Human-readable overall explanation of the finding.")
    assessed_at: str = Field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat()
    )
    profile_sample_count: int = Field(
        default=0,
        description="Number of training samples the behavioral model was built on."
    )
    is_cold_start: bool = Field(
        default=False,
        description="True when insufficient training data exists; result is non-authoritative."
    )


class AgentBehavioralProfile(BaseModel):
    """Persisted behavioral baseline model metadata for a single agent."""
    model_config = {"protected_namespaces": ()}

    agent_id: str = Field(description="Agent identifier this profile belongs to.")
    sample_count: int = Field(description="Number of audit log entries used for training.")
    tool_distribution: Dict[str, float] = Field(
        default_factory=dict,
        description="Fraction of calls per tool (tool_name -> proportion 0.0-1.0)."
    )
    avg_calls_per_session: float = Field(
        default=0.0,
        description="Mean number of tool calls per distinct session."
    )
    feature_means: Dict[str, float] = Field(
        default_factory=dict,
        description="Per-feature mean values derived during training."
    )
    feature_stds: Dict[str, float] = Field(
        default_factory=dict,
        description="Per-feature standard deviations derived during training."
    )
    feature_names: List[str] = Field(
        default_factory=list,
        description="Ordered list of feature names used by the ML model."
    )
    last_trained_at: str = Field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat(),
        description="ISO 8601 UTC timestamp when the model was last trained."
    )
    model_path: Optional[str] = Field(
        default=None,
        description="Filesystem path to the pickled IsolationForest model."
    )
    metadata: Dict[str, Any] = Field(
        default_factory=dict,
        description="Additional training context (contamination, n_estimators, etc.)."
    )

    def safe_dict(self) -> Dict[str, Any]:
        """Return dict safe for API responses (excludes raw model internals)."""
        return {
            "agent_id": self.agent_id,
            "sample_count": self.sample_count,
            "tool_distribution": self.tool_distribution,
            "avg_calls_per_session": round(self.avg_calls_per_session, 3),
            "feature_names": self.feature_names,
            "last_trained_at": self.last_trained_at,
            "model_path": self.model_path,
            "metadata": self.metadata,
        }
