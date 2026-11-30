"""Behavioral anomaly detector for AgentGuard Phase 3.1.

Loads persisted IsolationForest models and scores individual tool call
contexts, returning structured BehavioralAnomalyResult objects.
"""

import logging
import os
import pickle
from typing import List, Optional, Dict, Any

import numpy as np

from app.config import settings
from app.interceptor.models import ToolCallContext
from app.behavioral_profiler.models import (
    AgentBehavioralProfile,
    AnomalySeverity,
    AnomalyFinding,
    BehavioralAnomalyResult,
)
from app.behavioral_profiler.features import feature_extractor, FEATURE_NAMES
from app.behavioral_profiler.trainer import profile_trainer, ProfileTrainer

logger = logging.getLogger("agentguard.behavioral_profiler.detector")

# Score boundary below which a call is considered anomalous.
# IsolationForest score_samples returns values in roughly (-1, 0).
_DEFAULT_ANOMALY_THRESHOLD = -0.5

# Severity thresholds based on normalized score (0–100, higher = more anomalous)
_CRITICAL_NORM = 75
_HIGH_NORM = 55
_MEDIUM_NORM = 35


class BehavioralAnomalyDetector:
    """Performs real-time behavioral anomaly detection for intercepted agent tool calls."""

    def __init__(
        self,
        anomaly_threshold: Optional[float] = None,
        trainer: Optional[ProfileTrainer] = None,
    ) -> None:
        self.anomaly_threshold = anomaly_threshold or getattr(
            settings, "behavioral_anomaly_threshold", _DEFAULT_ANOMALY_THRESHOLD
        )
        self.trainer = trainer or profile_trainer

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    def detect(
        self,
        agent_id: str,
        context: ToolCallContext,
        profile: Optional[AgentBehavioralProfile],
        recent_history: Optional[List[Dict[str, Any]]] = None,
    ) -> BehavioralAnomalyResult:
        """Evaluate whether the current tool call deviates from the agent's baseline.

        Args:
            agent_id: Agent identity string.
            context: Current tool call context.
            profile: Loaded agent behavioral profile (None triggers cold-start path).
            recent_history: Optional preceding audit log dicts for repetition features.

        Returns:
            BehavioralAnomalyResult with score, severity, and per-feature findings.
        """
        min_samples = getattr(settings, "behavioral_min_training_samples", 10)

        # --- Cold-start path (no model or insufficient training data) ---
        if profile is None or profile.sample_count < min_samples:
            return self._cold_start_result(agent_id, profile)

        # --- Load model from disk (prioritize profile.model_path if present) ---
        loaded = None
        if profile and profile.model_path and os.path.exists(profile.model_path):
            try:
                with open(profile.model_path, "rb") as f:
                    payload = pickle.load(f)
                loaded = (payload["model"], payload.get("feature_names", FEATURE_NAMES))
            except Exception as exc:
                logger.warning("Failed loading model from profile.model_path %s: %s", profile.model_path, exc)

        if loaded is None:
            loaded = self.trainer.load_model(agent_id)

        if loaded is None:
            logger.warning(
                "Behavioral model missing on disk for agent '%s'; cold-start fallback.", agent_id
            )
            return self._cold_start_result(agent_id, profile)

        model, feat_names = loaded

        # --- Extract feature vector for current call ---
        # For pre-execution evaluation, duration is estimated by profile baseline mean
        estimated_duration = profile.feature_means.get("execution_duration_ms", 150.0)
        current_dict = {
            "tool_name": context.tool_name,
            "arguments": context.arguments,
            "timestamp": context.timestamp,
            "decision": "ALLOW",
            "execution_duration_ms": estimated_duration,
            "risk_score": 0,
        }
        vec = feature_extractor.extract_single_vector(current_dict, recent_history)

        # --- Score ---
        try:
            raw_score = float(model.score_samples(vec.reshape(1, -1))[0])
        except Exception as exc:
            logger.error("IsolationForest scoring failed for agent '%s': %s", agent_id, exc)
            return self._cold_start_result(agent_id, profile)

        # --- Normalize to 0–100 (0=normal, 100=very anomalous) ---
        # score_samples range is approximately (-1, 0) for contamination=0.1
        # Map: 0 → 0, -1 → 100; clip at boundaries
        normalized = int(max(0, min(100, round((-raw_score) * 100))))

        is_anomaly = raw_score < self.anomaly_threshold
        severity = self._classify_severity(normalized, is_anomaly)

        # --- Generate per-feature findings for explainability ---
        findings = self._build_findings(vec, feat_names, profile)

        explanation = self._build_explanation(
            agent_id, context.tool_name, raw_score, normalized, severity, findings, is_anomaly
        )

        return BehavioralAnomalyResult(
            agent_id=agent_id,
            anomaly_score=round(raw_score, 4),
            normalized_score=normalized,
            is_anomaly=is_anomaly,
            severity=severity,
            findings=findings,
            explanation=explanation,
            profile_sample_count=profile.sample_count,
            is_cold_start=False,
        )

    # ------------------------------------------------------------------
    # Cold-start
    # ------------------------------------------------------------------

    @staticmethod
    def _cold_start_result(
        agent_id: str,
        profile: Optional[AgentBehavioralProfile],
    ) -> BehavioralAnomalyResult:
        """Return a safe, non-authoritative result when training data is insufficient."""
        sample_count = profile.sample_count if profile else 0
        min_samples = getattr(settings, "behavioral_min_training_samples", 10)
        explanation = (
            f"Behavioral profiling for agent '{agent_id}' is in cold-start mode "
            f"({sample_count}/{min_samples} training samples collected). "
            "Anomaly detection deferred until baseline is established."
        )
        logger.info(
            "Cold-start behavioral result for agent '%s' (%d samples).", agent_id, sample_count
        )
        return BehavioralAnomalyResult(
            agent_id=agent_id,
            anomaly_score=0.0,
            normalized_score=0,
            is_anomaly=False,
            severity=AnomalySeverity.LOW,
            findings=[],
            explanation=explanation,
            profile_sample_count=sample_count,
            is_cold_start=True,
        )

    # ------------------------------------------------------------------
    # Severity classification
    # ------------------------------------------------------------------

    @staticmethod
    def _classify_severity(normalized: int, is_anomaly: bool) -> AnomalySeverity:
        """Map normalized anomaly score to severity category."""
        if not is_anomaly:
            return AnomalySeverity.LOW
        if normalized >= _CRITICAL_NORM:
            return AnomalySeverity.CRITICAL
        if normalized >= _HIGH_NORM:
            return AnomalySeverity.HIGH
        if normalized >= _MEDIUM_NORM:
            return AnomalySeverity.MEDIUM
        return AnomalySeverity.LOW

    # ------------------------------------------------------------------
    # Explainability
    # ------------------------------------------------------------------

    def _build_findings(
        self,
        vec: np.ndarray,
        feat_names: List[str],
        profile: AgentBehavioralProfile,
    ) -> List[AnomalyFinding]:
        """Compare each feature value against the profile baseline to identify outliers."""
        findings: List[AnomalyFinding] = []

        for i, name in enumerate(feat_names):
            if i >= len(vec):
                break
            observed = float(vec[i])
            mean = profile.feature_means.get(name, 0.0)
            std = profile.feature_stds.get(name, 1.0)

            # Z-score deviation
            deviation = abs(observed - mean) / max(std, 1e-6)

            if deviation < 1.5:
                continue  # Within normal range; skip minor deviations

            lo = mean - 2.0 * std
            hi = mean + 2.0 * std
            explanation = self._explain_feature(name, observed, mean, deviation)

            findings.append(AnomalyFinding(
                feature_name=name,
                observed_value=round(observed, 3),
                expected_range=(round(lo, 3), round(hi, 3)),
                deviation_score=round(deviation, 3),
                explanation=explanation,
            ))

        # Sort by deviation (most extreme first)
        findings.sort(key=lambda f: f.deviation_score, reverse=True)
        return findings[:5]  # Return top 5 most deviant features

    @staticmethod
    def _explain_feature(
        name: str, observed: float, mean: float, deviation: float
    ) -> str:
        """Generate a human-readable explanation for a deviant feature."""
        direction = "above" if observed > mean else "below"
        base = f"Feature '{name}' is {deviation:.1f}σ {direction} normal baseline (observed={observed:.2f}, baseline mean={mean:.2f})."

        messages = {
            "tool_encoded": "Unusual tool type detected — agent is using an unexpected tool category.",
            "hour_of_day": "Tool called outside typical business hours — potential off-hours access.",
            "day_of_week": "Tool called on atypical weekday — possible weekend unauthorized access.",
            "arg_count": "Unusually high or low argument count — may indicate parameter manipulation.",
            "execution_duration_ms": "Execution time significantly deviates from norm — possible timing attack or overload.",
            "is_blocked": "Elevated block rate — repeated policy violations detected.",
            "risk_score": "Risk score substantially above baseline — multiple security signals firing.",
            "has_sensitive_path": "Sensitive file path access significantly above baseline — possible data exfiltration.",
            "tool_repetition": "Same tool called repeatedly in short succession — potential DoS or scanning pattern.",
        }
        hint = messages.get(name, "")
        return f"{base} {hint}".strip()

    @staticmethod
    def _build_explanation(
        agent_id: str,
        tool_name: str,
        raw_score: float,
        normalized: int,
        severity: AnomalySeverity,
        findings: List[AnomalyFinding],
        is_anomaly: bool,
    ) -> str:
        """Compose a comprehensive narrative explanation of the anomaly result."""
        if not is_anomaly:
            return (
                f"Agent '{agent_id}' call to '{tool_name}' is consistent with normal behavior "
                f"(anomaly score: {raw_score:.3f}, normalized: {normalized}/100)."
            )

        top = findings[:2]
        top_txt = "; ".join(f.explanation for f in top) if top else "Multiple feature deviations."
        return (
            f"BEHAVIORAL ANOMALY DETECTED for agent '{agent_id}' calling '{tool_name}'. "
            f"Severity: {severity.value}. Normalized score: {normalized}/100. "
            f"Top deviations: {top_txt}"
        )


# Global singleton
behavioral_detector = BehavioralAnomalyDetector()
