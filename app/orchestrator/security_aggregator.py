"""Security Signal Aggregator for AgentGuard Phase 3.4.

Collects and normalizes security signals from all detection modules
into a unified UnifiedSecuritySignal for a single tool call.
"""

import logging
from typing import Dict, Any, Optional, List

from app.orchestrator.models import (
    SecuritySignal,
    SignalSource,
    SignalSeverity,
    UnifiedSecuritySignal,
)
from app.interceptor.models import ToolCallContext

logger = logging.getLogger("agentguard.orchestrator.aggregator")


class SecuritySignalAggregator:
    """Collects findings from all security modules and normalizes them."""

    def aggregate(
        self,
        context: ToolCallContext,
        findings: Dict[str, Any],
    ) -> UnifiedSecuritySignal:
        """Build a UnifiedSecuritySignal from module findings.

        Args:
            context: The intercepted tool call context.
            findings: Dict with keys: "injection", "sensitive", "intent",
                      "behavioral", "risk", "response".

        Returns:
            UnifiedSecuritySignal aggregating all signals.
        """
        signals: List[SecuritySignal] = []

        # 1. Prompt injection signal
        injection = findings.get("injection")
        if injection:
            try:
                self._add_injection_signal(injection, signals)
            except Exception as exc:
                logger.warning("Failed to aggregate injection signal: %s", exc)

        # 2. Sensitive data signal
        sensitive = findings.get("sensitive")
        if sensitive:
            try:
                self._add_sensitive_signal(sensitive, signals)
            except Exception as exc:
                logger.warning("Failed to aggregate sensitive data signal: %s", exc)

        # 3. Intent verification signal
        intent = findings.get("intent")
        if intent:
            try:
                self._add_intent_signal(intent, signals)
            except Exception as exc:
                logger.warning("Failed to aggregate intent signal: %s", exc)

        # 4. Behavioral anomaly signal
        behavioral = findings.get("behavioral")
        if behavioral:
            try:
                self._add_behavioral_signal(behavioral, signals)
            except Exception as exc:
                logger.warning("Failed to aggregate behavioral signal: %s", exc)

        # 5. Risk assessment signal (summary)
        risk = findings.get("risk")
        if risk:
            try:
                self._add_risk_signal(risk, signals)
            except Exception as exc:
                logger.warning("Failed to aggregate risk signal: %s", exc)

        # 6. Response inspection signal
        response = findings.get("response")
        if response:
            try:
                self._add_response_signal(response, signals)
            except Exception as exc:
                logger.warning("Failed to aggregate response signal: %s", exc)

        # Aggregate score: sum of contributions, capped at 100
        total_score = min(sum(s.score_contribution for s in signals), 100)

        return UnifiedSecuritySignal(
            call_id=context.call_id,
            agent_id=context.agent_id,
            session_id=context.session_id,
            tool_name=context.tool_name,
            signals=signals,
            aggregated_score=total_score,
        )

    # ------------------------------------------------------------------
    # Private per-module signal builders
    # ------------------------------------------------------------------

    def _add_injection_signal(self, result: Any, signals: List[SecuritySignal]) -> None:
        if not result.threat_detected and not result.is_suspicious:
            return
        severity = SignalSeverity.HIGH if result.threat_detected else SignalSeverity.MEDIUM
        score = int(result.confidence_score * 40) if result.threat_detected else int(result.confidence_score * 20)
        signals.append(SecuritySignal(
            source=SignalSource.PROMPT_INJECTION,
            severity=severity,
            title=f"Prompt Injection Detected ({result.category.value if result.category else 'unknown'})",
            description=result.explanation or "Prompt injection pattern found.",
            score_contribution=min(score, 40),
        ))

    def _add_sensitive_signal(self, result: Any, signals: List[SecuritySignal]) -> None:
        if not result.threat_detected and not result.is_suspicious:
            return
        sev_map = {"critical": SignalSeverity.CRITICAL, "high": SignalSeverity.HIGH,
                   "medium": SignalSeverity.MEDIUM, "low": SignalSeverity.LOW}
        sev_str = result.overall_severity.value.lower() if result.overall_severity else "medium"
        severity = sev_map.get(sev_str, SignalSeverity.MEDIUM)
        score_map = {SignalSeverity.CRITICAL: 35, SignalSeverity.HIGH: 25,
                     SignalSeverity.MEDIUM: 15, SignalSeverity.LOW: 5}
        signals.append(SecuritySignal(
            source=SignalSource.SENSITIVE_DATA,
            severity=severity,
            title="Sensitive Data Detected in Arguments",
            description=result.explanation or "Sensitive information found.",
            score_contribution=score_map.get(severity, 15),
        ))

    def _add_intent_signal(self, result: Any, signals: List[SecuritySignal]) -> None:
        from app.intent_verifier.models import ScopeDecision
        if result.decision == ScopeDecision.ALLOW:
            return
        severity = SignalSeverity.HIGH if result.decision == ScopeDecision.BLOCK else SignalSeverity.MEDIUM
        score = 30 if result.decision == ScopeDecision.BLOCK else 15
        signals.append(SecuritySignal(
            source=SignalSource.INTENT_VERIFICATION,
            severity=severity,
            title=f"Intent Verification: {result.decision.value}",
            description=result.reason,
            score_contribution=score,
        ))

    def _add_behavioral_signal(self, result: Any, signals: List[SecuritySignal]) -> None:
        if not result.is_anomaly or result.is_cold_start:
            return
        from app.behavioral_profiler.models import AnomalySeverity
        sev_map = {AnomalySeverity.LOW: SignalSeverity.LOW,
                   AnomalySeverity.MEDIUM: SignalSeverity.MEDIUM,
                   AnomalySeverity.HIGH: SignalSeverity.HIGH,
                   AnomalySeverity.CRITICAL: SignalSeverity.CRITICAL}
        score_map = {AnomalySeverity.LOW: 10, AnomalySeverity.MEDIUM: 20,
                     AnomalySeverity.HIGH: 30, AnomalySeverity.CRITICAL: 40}
        severity = sev_map.get(result.severity, SignalSeverity.MEDIUM)
        signals.append(SecuritySignal(
            source=SignalSource.BEHAVIORAL_ANOMALY,
            severity=severity,
            title=f"Behavioral Anomaly ({result.severity.value})",
            description=result.explanation,
            score_contribution=min(score_map.get(result.severity, 20), 40),
        ))

    def _add_risk_signal(self, risk: Any, signals: List[SecuritySignal]) -> None:
        from app.risk_engine.models import RiskLevel
        if risk.risk_level in (RiskLevel.LOW,):
            return
        sev_map = {RiskLevel.MEDIUM: SignalSeverity.MEDIUM,
                   RiskLevel.HIGH: SignalSeverity.HIGH,
                   RiskLevel.CRITICAL: SignalSeverity.CRITICAL}
        severity = sev_map.get(risk.risk_level, SignalSeverity.MEDIUM)
        signals.append(SecuritySignal(
            source=SignalSource.RISK_ENGINE,
            severity=severity,
            title=f"Contextual Risk Score: {risk.risk_score}/100 ({risk.risk_level.value})",
            description=risk.explanation,
            score_contribution=min(risk.risk_score // 3, 30),
        ))

    def _add_response_signal(self, result: Any, signals: List[SecuritySignal]) -> None:
        from app.response_inspector.models import ResponseSecurityAction
        if result.action == ResponseSecurityAction.ALLOW and not result.is_suspicious:
            return
        sev_map = {"critical": SignalSeverity.CRITICAL, "high": SignalSeverity.HIGH,
                   "medium": SignalSeverity.MEDIUM, "low": SignalSeverity.LOW}
        sev_str = result.overall_severity.value.lower() if result.overall_severity else "medium"
        severity = sev_map.get(sev_str, SignalSeverity.MEDIUM)
        score_map = {SignalSeverity.CRITICAL: 35, SignalSeverity.HIGH: 25,
                     SignalSeverity.MEDIUM: 15, SignalSeverity.LOW: 5}
        signals.append(SecuritySignal(
            source=SignalSource.RESPONSE_INSPECTION,
            severity=severity,
            title=f"Suspicious Tool Response ({result.action.value})",
            description=result.explanation,
            score_contribution=score_map.get(severity, 15),
        ))


# Global singleton
signal_aggregator = SecuritySignalAggregator()
