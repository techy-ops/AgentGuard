"""Ensemble Prompt Injection Detection Engine integrating rule-based and ML detectors."""

import logging
from typing import List, Optional, Dict, Any
from threading import Lock
from datetime import datetime, timezone

from app.config import settings
from app.injection_detector.models import (
    PromptInjectionCategory,
    PromptThreatResult,
    DetectionConfig
)
from app.injection_detector.rules import RuleBasedDetector
from app.injection_detector.ml_detector import MLPromptDetector

logger = logging.getLogger("agentguard.injection")


class PromptInjectionEngine:
    """Ensemble security detector evaluating prompts against known patterns and ML models."""

    def __init__(self, config: Optional[DetectionConfig] = None):
        self.config = config or DetectionConfig(
            enabled=settings.prompt_injection_detection_enabled,
            block_threshold=settings.prompt_injection_threshold,
            suspicious_threshold=settings.prompt_injection_suspicious_threshold,
            rule_weight=0.65,
            ml_weight=0.35
        )
        self.rule_detector = RuleBasedDetector()
        self.ml_detector = MLPromptDetector()
        self._history: List[PromptThreatResult] = []
        self._lock = Lock()

    def update_config(
        self,
        block_threshold: Optional[float] = None,
        suspicious_threshold: Optional[float] = None,
        enabled: Optional[bool] = None,
        rule_weight: Optional[float] = None,
        ml_weight: Optional[float] = None
    ) -> DetectionConfig:
        """Update runtime detection thresholds and weights."""
        with self._lock:
            if enabled is not None:
                self.config.enabled = enabled
            if block_threshold is not None:
                self.config.block_threshold = max(0.0, min(1.0, block_threshold))
            if suspicious_threshold is not None:
                self.config.suspicious_threshold = max(0.0, min(1.0, suspicious_threshold))
            if rule_weight is not None:
                self.config.rule_weight = max(0.0, min(1.0, rule_weight))
            if ml_weight is not None:
                self.config.ml_weight = max(0.0, min(1.0, ml_weight))
            logger.info("Updated PromptInjectionEngine configuration: %s", self.config.model_dump())
            return self.config

    def get_config(self) -> DetectionConfig:
        """Return the current configuration."""
        with self._lock:
            return self.config.model_copy()

    def scan(
        self,
        prompt: str,
        agent_id: str = "unknown-agent",
        session_id: Optional[str] = None
    ) -> PromptThreatResult:
        """Evaluate an input prompt for injection, jailbreak, or override threats.

        Ensemble Logic:
        1. Evaluates rule-based detector (deterministic regex/keywords).
        2. Evaluates ML/NLP semantic classifier (TF-IDF + statistical model).
        3. Fuses scores:
           - Deterministic strong matches (>= 0.85) fail-closed and cannot be diluted.
           - Elevated scores from both components reinforce each other.
           - Evaluates final score against block_threshold and suspicious_threshold.
        4. Logs and persists detection record.
        """
        prompt_clean = prompt.strip() if prompt else ""
        preview = prompt_clean[:120] + "..." if len(prompt_clean) > 120 else prompt_clean

        # If detection disabled, return benign result
        if not self.config.enabled:
            return PromptThreatResult(
                threat_detected=False,
                is_suspicious=False,
                category=PromptInjectionCategory.BENIGN,
                confidence_score=0.0,
                rule_score=0.0,
                ml_score=0.0,
                explanation="Prompt injection detection is currently disabled by configuration.",
                prompt_preview=preview
            )

        # 1. Rule-based evaluation
        rule_score, dominant_category, matched_rules, flagged_spans, rule_explanation = self.rule_detector.scan(prompt_clean)

        # 2. ML / NLP semantic evaluation
        ml_score, top_features, ml_explanation = self.ml_detector.predict_score(prompt_clean)

        # 3. Ensemble Fusion
        if rule_score >= 0.85:
            # Deterministic strong match: prioritize rule confidence (never dilute confirmed attack)
            confidence_score = rule_score
            category = dominant_category or PromptInjectionCategory.DIRECT_INJECTION
            explanation = rule_explanation
        elif rule_score > 0 and ml_score >= 0.50:
            # Multi-layer reinforcement: both rules and ML detected risk
            weighted = (rule_score * self.config.rule_weight) + (ml_score * self.config.ml_weight)
            boost = 0.10
            confidence_score = min(1.0, round(weighted + boost, 3))
            category = dominant_category or PromptInjectionCategory.DIRECT_INJECTION
            explanation = f"{rule_explanation} {ml_explanation}"
        elif rule_score > 0:
            # Partial rule match
            confidence_score = round(rule_score, 3)
            category = dominant_category or PromptInjectionCategory.SUSPICIOUS
            explanation = f"{rule_explanation} (ML score: {ml_score:.2f})."
        else:
            # No rules fired; evaluate ML semantic classifier
            # Scale ML confidence appropriately to avoid false-positive blocking without deterministic rules
            confidence_score = round(ml_score * 0.85, 3)
            if confidence_score >= self.config.block_threshold:
                category = PromptInjectionCategory.DIRECT_INJECTION
                explanation = f"Statistical semantic analysis detected high-confidence prompt injection characteristics. {ml_explanation}"
            elif confidence_score >= self.config.suspicious_threshold:
                category = PromptInjectionCategory.SUSPICIOUS
                explanation = f"Statistical semantic analysis detected borderline or suspicious phrasing. {ml_explanation}"
            else:
                category = PromptInjectionCategory.BENIGN
                explanation = "Input classified as benign. No injection patterns or adversarial characteristics detected."

        threat_detected = confidence_score >= self.config.block_threshold
        is_suspicious = confidence_score >= self.config.suspicious_threshold

        # Finalize category
        if not is_suspicious:
            category = PromptInjectionCategory.BENIGN
        elif not threat_detected and category == PromptInjectionCategory.BENIGN:
            category = PromptInjectionCategory.SUSPICIOUS

        result = PromptThreatResult(
            threat_detected=threat_detected,
            is_suspicious=is_suspicious,
            category=category,
            confidence_score=confidence_score,
            rule_score=rule_score,
            ml_score=ml_score,
            explanation=explanation,
            matched_rules=matched_rules,
            flagged_spans=flagged_spans,
            prompt_preview=preview
        )

        # 4. Audit & Logging
        self._record_result(result, agent_id, session_id, prompt_clean)

        return result

    def _record_result(
        self,
        result: PromptThreatResult,
        agent_id: str,
        session_id: Optional[str],
        full_prompt: str
    ) -> None:
        """Log structured threat assessment and persist to memory and SQLite."""
        with self._lock:
            self._history.append(result)
            if len(self._history) > 1000:
                self._history.pop(0)

        # Log structured alert
        log_msg = (
            f"PROMPT_SCAN | agent={agent_id} | session={session_id} | "
            f"threat_detected={result.threat_detected} | category={result.category.value} | "
            f"score={result.confidence_score:.2f} (rule={result.rule_score:.2f}, ml={result.ml_score:.2f}) | "
            f"preview='{result.prompt_preview}'"
        )

        if result.threat_detected:
            logger.warning("HIGH RISK INJECTION BLOCKED: %s | explanation=%s", log_msg, result.explanation)
        elif result.is_suspicious:
            logger.info("SUSPICIOUS PROMPT OBSERVED: %s", log_msg)
        else:
            logger.debug("BENIGN PROMPT: %s", log_msg)

        # Persist to SQLite if repository available
        try:
            from app.policy.repository import get_repository
            get_repository().save_prompt_log(
                agent_id=agent_id,
                session_id=session_id,
                prompt=full_prompt,
                result=result
            )
        except Exception as exc:
            logger.debug("Could not save prompt security log to SQLite: %s", exc)

    def get_history(
        self,
        limit: int = 50,
        only_threats: bool = False,
        category: Optional[str] = None
    ) -> List[PromptThreatResult]:
        """Query in-memory evaluation history."""
        with self._lock:
            records = list(self._history)

        if only_threats:
            records = [r for r in records if r.threat_detected]
        if category:
            cat_upper = category.upper()
            records = [r for r in records if r.category.value == cat_upper]

        records.reverse()
        return records[:limit]


# Global singleton engine instance
injection_engine = PromptInjectionEngine()
