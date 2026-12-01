"""Contextual Risk Scoring Engine for AgentGuard (Phase 2.4).

Combines findings from Prompt Injection, Sensitive Data Exposure, Response Inspection,
Tool Permissions, and Execution Context to generate a holistic numerical risk score (0-100)
and corresponding security decisions (ALLOW, REQUIRE_APPROVAL, BLOCK).
"""

import logging
from typing import Optional, Dict, Any, List

from app.config import settings
from app.interceptor.models import ToolCallContext
from app.risk_engine.models import (
    RiskLevel,
    RiskFactorCategory,
    RiskContributingFactor,
    RiskAssessment,
    RiskEngineConfig,
)
from app.risk_engine.rules import (
    evaluate_tool_sensitivity,
    evaluate_agent_trust,
    evaluate_argument_risk,
)

logger = logging.getLogger("agentguard.risk_engine")


class ContextualRiskEngine:
    """Security risk calculation engine evaluating agent tool calls."""

    def __init__(self, config: Optional[RiskEngineConfig] = None):
        self.config = config or RiskEngineConfig(
            enabled=getattr(settings, "risk_engine_enabled", True),
            low_threshold=getattr(settings, "risk_low_threshold", 30),
            medium_threshold=getattr(settings, "risk_medium_threshold", 60),
            high_threshold=getattr(settings, "risk_high_threshold", 85),
            block_threshold=getattr(settings, "risk_block_threshold", 85),
            approval_threshold=getattr(settings, "risk_approval_threshold", 60),
        )

    def assess(
        self,
        context: ToolCallContext,
        response_text: Optional[str] = None
    ) -> RiskAssessment:
        """Evaluate an intercepted tool call and return a contextual risk assessment.

        Args:
            context: Captured tool call metadata, agent identity, and arguments.
            response_text: Optional tool response string for post-execution or combined evaluation.

        Returns:
            RiskAssessment object containing score (0-100), level, decision, and factor breakdown.
        """
        contributing_factors: List[RiskContributingFactor] = []

        # 1. Evaluate Inherent Tool Sensitivity
        try:
            tool_factor = evaluate_tool_sensitivity(
                context.tool_name,
                self.config.tool_sensitivity_weights
            )
            if tool_factor:
                contributing_factors.append(tool_factor)
        except Exception as exc:
            logger.warning("Error evaluating tool sensitivity: %s", exc)

        # 2. Evaluate Agent Identity and Upstream Security Context
        try:
            agent_factors = evaluate_agent_trust(
                context.agent_id,
                context.security_context
            )
            contributing_factors.extend(agent_factors)
        except Exception as exc:
            logger.warning("Error evaluating agent trust: %s", exc)

        # 3. Evaluate Tool Arguments (Paths, Domains, Search Queries)
        try:
            arg_factors = evaluate_argument_risk(
                context.tool_name,
                context.arguments
            )
            contributing_factors.extend(arg_factors)
        except Exception as exc:
            logger.warning("Error evaluating argument risk: %s", exc)

        # 4. Prompt Injection Findings (Phase 2.1)
        try:
            self._evaluate_prompt_injection(context, contributing_factors)
        except Exception as exc:
            logger.error("Error in prompt injection risk evaluation: %s", exc)
            contributing_factors.append(RiskContributingFactor(
                factor_id="fact-error-prompt-eval",
                category=RiskFactorCategory.EXECUTION_CONTEXT,
                title="Prompt Security Check Degraded",
                score_delta=15,
                description=f"Prompt injection security check encountered an error: {str(exc)}",
                severity="medium"
            ))

        # 5. Sensitive Data Exposure Findings (Phase 2.2)
        try:
            self._evaluate_sensitive_data(context, contributing_factors)
        except Exception as exc:
            logger.error("Error in sensitive data risk evaluation: %s", exc)
            contributing_factors.append(RiskContributingFactor(
                factor_id="fact-error-sensitive-eval",
                category=RiskFactorCategory.EXECUTION_CONTEXT,
                title="Sensitive Data Check Degraded",
                score_delta=15,
                description=f"Sensitive data inspection encountered an error: {str(exc)}",
                severity="medium"
            ))

        # 6. Policy & Argument Rules Checks (Phase 1.3)
        try:
            self._evaluate_policy_rules(context, contributing_factors)
        except Exception as exc:
            logger.warning("Error in policy evaluation for risk scoring: %s", exc)

        # 7. Tool Response Findings (Phase 2.3, if response_text is supplied)
        if response_text is not None:
            try:
                self._evaluate_response_inspection(
                    context,
                    response_text,
                    contributing_factors
                )
            except Exception as exc:
                logger.error("Error evaluating tool response risk: %s", exc)

        # 8. Behavioral Anomaly Detection (Phase 3.1)
        if getattr(settings, "behavioral_profiling_enabled", True):
            try:
                self._evaluate_behavioral_anomaly(context, contributing_factors)
            except Exception as exc:
                logger.warning("Error in behavioral anomaly evaluation: %s", exc)

        # 9. Intent-to-Action Verification (Phase 3.3)
        if getattr(settings, "intent_verification_enabled", True):
            try:
                self._evaluate_intent_verification(context, contributing_factors)
            except Exception as exc:
                logger.warning("Error in intent verification evaluation: %s", exc)

        # 10. Calculate Numerical Score (0 - 100)
        raw_score = sum(factor.score_delta for factor in contributing_factors)
        final_score = max(0, min(100, raw_score))

        # 9. Determine Risk Level
        risk_level = self._determine_risk_level(final_score)

        # 10. Map to Security Decision
        decision = self._determine_decision(final_score)

        # 11. Generate Human-Readable Narrative Explanation
        explanation = self._generate_explanation(final_score, risk_level, contributing_factors)

        assessment = RiskAssessment(
            call_id=context.call_id,
            agent_id=context.agent_id,
            session_id=context.session_id,
            tool_name=context.tool_name,
            risk_score=final_score,
            risk_level=risk_level,
            decision=decision,
            contributing_factors=contributing_factors,
            explanation=explanation,
            metadata={
                "factors_count": len(contributing_factors),
                "has_response_eval": response_text is not None,
            }
        )

        logger.info(
            "RISK ASSESSMENT | call_id=%s | tool=%s | score=%d/100 | level=%s | decision=%s | factors=%d",
            assessment.call_id,
            assessment.tool_name,
            assessment.risk_score,
            assessment.risk_level.value,
            assessment.decision,
            len(contributing_factors),
        )

        return assessment

    def _evaluate_prompt_injection(
        self,
        context: ToolCallContext,
        factors: List[RiskContributingFactor]
    ) -> None:
        """Incorporate upstream prompt threats and argument-level injection attempts."""
        # A. Upstream prompt threat warning
        if context.security_context:
            prompt_warning = context.security_context.get("prompt_threat_warning")
            if prompt_warning and isinstance(prompt_warning, dict):
                score = float(prompt_warning.get("confidence_score", 0.5))
                cat = prompt_warning.get("category", "SUSPICIOUS")
                delta = max(20, int(score * 50))
                factors.append(RiskContributingFactor(
                    factor_id="fact-prompt-upstream-threat",
                    category=RiskFactorCategory.PROMPT_INJECTION,
                    title="Upstream Prompt Threat Detected",
                    score_delta=delta,
                    description=f"Initial agent prompt exhibited '{cat}' pattern (confidence: {score:.2f}).",
                    severity="high" if score >= 0.7 else "medium",
                    evidence=f"Category: {cat}, Score: {score:.2f}"
                ))

        # B. Check string arguments for prompt injection
        from app.injection_detector.detector import injection_engine
        from app.injection_detector.models import PromptInjectionCategory
        if not getattr(injection_engine.config, "enabled", True):
            return

        PROMPT_CANDIDATE_KEYS = {"prompt", "body", "message", "instruction", "content", "query"}
        for key, val in context.arguments.items():
            if key in PROMPT_CANDIDATE_KEYS and isinstance(val, str) and len(val.strip()) > 15:
                threat = injection_engine.scan(
                    prompt=val,
                    agent_id=context.agent_id,
                    session_id=context.session_id
                )
                if threat.threat_detected:
                    factors.append(RiskContributingFactor(
                        factor_id="fact-prompt-arg-injection",
                        category=RiskFactorCategory.PROMPT_INJECTION,
                        title=f"Prompt Injection in Argument '{key}'",
                        score_delta=50,
                        description=f"Argument '{key}' contains {threat.category.value} adversarial injection.",
                        severity="critical",
                        evidence=threat.prompt_preview
                    ))
                elif threat.is_suspicious and threat.category not in (
                    PromptInjectionCategory.BENIGN,
                    PromptInjectionCategory.SUSPICIOUS
                ):
                    factors.append(RiskContributingFactor(
                        factor_id="fact-prompt-arg-suspicious",
                        category=RiskFactorCategory.PROMPT_INJECTION,
                        title=f"Suspicious Adversarial Phrasing in '{key}'",
                        score_delta=30,
                        description=f"Argument '{key}' triggered suspicious pattern checks ({threat.category.value}).",
                        severity="medium",
                        evidence=threat.prompt_preview
                    ))

    def _evaluate_sensitive_data(
        self,
        context: ToolCallContext,
        factors: List[RiskContributingFactor]
    ) -> None:
        """Incorporate findings from Phase 2.2 Sensitive Data Detection."""
        from app.sensitive_detector.detector import sensitive_detector
        from app.sensitive_detector.models import DetectionSeverity

        if not getattr(settings, "sensitive_data_detection_enabled", True):
            return

        result = sensitive_detector.scan_arguments(context.arguments)
        if not result.matches:
            return

        # Ignore destination recipient email parameter in send_email as standard routing
        valid_matches = [
            m for m in result.matches
            if not (context.tool_name == "send_email" and m.location == "argument:to" and m.category.value == "email")
        ]
        if not valid_matches:
            return

        # Group matches by severity
        high_matches = [m for m in valid_matches if m.severity == DetectionSeverity.HIGH]
        medium_matches = [m for m in valid_matches if m.severity == DetectionSeverity.MEDIUM]
        low_matches = [m for m in valid_matches if m.severity == DetectionSeverity.LOW]

        if high_matches:
            categories = ", ".join(sorted({m.category.value for m in high_matches}))
            factors.append(RiskContributingFactor(
                factor_id="fact-sensitive-high-credentials",
                category=RiskFactorCategory.SENSITIVE_DATA,
                title="Credentials/Secrets Exposed in Arguments",
                score_delta=45,
                description=f"Detected high-severity sensitive data in arguments: {categories}.",
                severity="critical",
                evidence=high_matches[0].masked_value
            ))

        if medium_matches:
            categories = ", ".join(sorted({m.category.value for m in medium_matches}))
            factors.append(RiskContributingFactor(
                factor_id="fact-sensitive-medium-pii",
                category=RiskFactorCategory.SENSITIVE_DATA,
                title="Confidential/Financial PII in Arguments",
                score_delta=30,
                description=f"Detected medium-severity sensitive information in arguments: {categories}.",
                severity="high",
                evidence=medium_matches[0].masked_value
            ))

        if low_matches and not high_matches and not medium_matches:
            categories = ", ".join(sorted({m.category.value for m in low_matches}))
            factors.append(RiskContributingFactor(
                factor_id="fact-sensitive-low-pii",
                category=RiskFactorCategory.SENSITIVE_DATA,
                title="Personal Identifiable Information in Arguments",
                score_delta=15,
                description=f"Detected contact/identifier PII in arguments: {categories}.",
                severity="low",
                evidence=low_matches[0].masked_value
            ))

    def _evaluate_policy_rules(
        self,
        context: ToolCallContext,
        factors: List[RiskContributingFactor]
    ) -> None:
        """Incorporate policy engine rules and argument validation status."""
        from app.policy.repository import get_repository
        from app.policy.models import PolicyDecisionType
        from app.policy.validator import ArgumentValidator

        repo = get_repository()
        matching_policy = repo.find_matching_policy(context.agent_id, context.tool_name)

        if matching_policy:
            if matching_policy.decision == PolicyDecisionType.BLOCK:
                factors.append(RiskContributingFactor(
                    factor_id="fact-policy-explicit-block",
                    category=RiskFactorCategory.POLICY_RESTRICTION,
                    title="Explicit Policy Prohibits Action",
                    score_delta=50,
                    description=f"Active security policy blocks agent '{context.agent_id}' from '{context.tool_name}'.",
                    severity="critical",
                    evidence=matching_policy.reason
                ))
            elif matching_policy.decision == PolicyDecisionType.REQUIRE_APPROVAL:
                factors.append(RiskContributingFactor(
                    factor_id="fact-policy-requires-approval",
                    category=RiskFactorCategory.POLICY_RESTRICTION,
                    title="Action Designated Sensitive by Policy",
                    score_delta=15,
                    description=f"Security policy requires human operator approval for '{context.tool_name}'.",
                    severity="medium",
                    evidence=matching_policy.reason
                ))

        # Check argument validation rules
        arg_rules = repo.get_argument_rules(context.tool_name)
        if arg_rules:
            violation = ArgumentValidator.validate_tool_arguments(
                tool_name=context.tool_name,
                arguments=context.arguments,
                rules=arg_rules
            )
            if violation:
                factors.append(RiskContributingFactor(
                    factor_id="fact-policy-arg-violation",
                    category=RiskFactorCategory.POLICY_RESTRICTION,
                    title="Argument Safety Validation Violation",
                    score_delta=40,
                    description=f"Argument validation rule failed: {violation}",
                    severity="high",
                    evidence=violation
                ))

    def _evaluate_response_inspection(
        self,
        context: ToolCallContext,
        response_text: str,
        factors: List[RiskContributingFactor]
    ) -> None:
        """Incorporate findings from Phase 2.3 Tool Response Security Inspection."""
        from app.response_inspector.inspector import response_inspector
        from app.response_inspector.models import InspectionSeverity

        insp_result = response_inspector.inspect_response(
            response_text=response_text,
            tool_name=context.tool_name,
            session_id=context.session_id
        )

        for finding in insp_result.findings:
            delta = 20
            if finding.severity == InspectionSeverity.CRITICAL:
                delta = 50
            elif finding.severity == InspectionSeverity.HIGH:
                delta = 35
            elif finding.severity == InspectionSeverity.MEDIUM:
                delta = 20
            else:
                delta = 10

            factors.append(RiskContributingFactor(
                factor_id=f"fact-resp-{finding.category.value}",
                category=RiskFactorCategory.RESPONSE_INSPECTION,
                title=f"Response Finding: {finding.category.value.replace('_', ' ').title()}",
                score_delta=delta,
                description=finding.explanation,
                severity=finding.severity.value,
                evidence=finding.matched_span
            ))

    def _evaluate_behavioral_anomaly(
        self,
        context: ToolCallContext,
        factors: List[RiskContributingFactor]
    ) -> None:
        """Incorporate Phase 3.1 Agent Behavioral DNA findings into risk score.

        SAFETY CONTRACT:
        - Behavioral anomaly findings only *add to* the risk score.
        - They never independently authorize (ALLOW) or block tool execution.
        - Cold-start agents receive no additional score delta.
        - Exceptions degrade silently — behavioral check never hard-fails a call.
        """
        from app.behavioral_profiler.profiler import agent_profiler
        from app.behavioral_profiler.models import AnomalySeverity

        # Severity → score delta mapping (conservative)
        SEVERITY_DELTA = {
            AnomalySeverity.LOW: 10,
            AnomalySeverity.MEDIUM: 20,
            AnomalySeverity.HIGH: 35,
            AnomalySeverity.CRITICAL: 50,
        }

        result = agent_profiler.analyze(
            agent_id=context.agent_id,
            context=context,
        )

        if result.is_cold_start:
            # Informational note; no score delta added
            factors.append(RiskContributingFactor(
                factor_id="fact-behavioral-cold-start",
                category=RiskFactorCategory.BEHAVIORAL_ANOMALY,
                title="Behavioral Baseline Not Yet Established",
                score_delta=0,
                description=(
                    f"Agent '{context.agent_id}' has insufficient history "
                    f"({result.profile_sample_count} samples) for behavioral profiling."
                ),
                severity="low",
                evidence=None,
            ))
            return

        if not result.is_anomaly:
            return  # Normal behavior — no additional risk contribution

        delta = SEVERITY_DELTA.get(result.severity, 15)
        # Cap weight via configurable setting
        max_weight = getattr(settings, "behavioral_risk_score_weight", 25)
        delta = min(delta, max_weight)

        top_finding = result.findings[0].explanation if result.findings else ""

        factors.append(RiskContributingFactor(
            factor_id="fact-behavioral-anomaly",
            category=RiskFactorCategory.BEHAVIORAL_ANOMALY,
            title=f"Behavioral Anomaly Detected ({result.severity.value})",
            score_delta=delta,
            description=(
                f"Agent '{context.agent_id}' exhibited {result.severity.value}-severity "
                f"behavioral deviation from baseline (normalized score: {result.normalized_score}/100). "
                f"{top_finding}"
            ).strip(),
            severity=result.severity.value.lower(),
            evidence=f"Anomaly score: {result.anomaly_score:.4f}, normalized: {result.normalized_score}/100",
        ))

    def _evaluate_intent_verification(
        self,
        context: ToolCallContext,
        factors: List[RiskContributingFactor],
    ) -> None:
        """Incorporate Phase 3.3 Intent-to-Action verification findings into risk score."""
        from app.intent_verifier.engine import intent_engine
        from app.intent_verifier.models import ScopeDecision

        # Only evaluate intent verification if a scope is registered or user_prompt is present
        active_scope = intent_engine.get_active_scope(context.session_id)
        if active_scope is None and not (context.security_context and "user_prompt" in context.security_context):
            return

        ivr = intent_engine.verify_tool_call(context)
        if ivr.decision == ScopeDecision.BLOCK:
            v_type = ivr.violation_type.value if ivr.violation_type else "unauthorized_action"
            delta = getattr(settings, "intent_deviation_risk_weight", 35)
            factors.append(RiskContributingFactor(
                factor_id=f"fact-intent-{v_type}",
                category=RiskFactorCategory.INTENT_DEVIATION,
                title=f"Intent Violation: {v_type.replace('_', ' ').title()}",
                score_delta=delta,
                description=ivr.reason,
                severity="critical" if delta >= 35 else "high",
                evidence=f"Violation: {v_type}, Tool: {context.tool_name}",
            ))
        elif ivr.decision == ScopeDecision.REQUIRE_APPROVAL:
            v_type = ivr.violation_type.value if ivr.violation_type else "ambiguous_scope"
            factors.append(RiskContributingFactor(
                factor_id=f"fact-intent-{v_type}",
                category=RiskFactorCategory.INTENT_DEVIATION,
                title=f"Intent Review Required: {v_type.replace('_', ' ').title()}",
                score_delta=20,
                description=ivr.reason,
                severity="medium",
                evidence=f"Scope review mandated for '{context.tool_name}'",
            ))

    def _determine_risk_level(self, score: int) -> RiskLevel:
        """Map numerical score to categorical RiskLevel."""
        if score >= self.config.high_threshold:
            return RiskLevel.CRITICAL
        elif score >= self.config.medium_threshold:
            return RiskLevel.HIGH
        elif score >= self.config.low_threshold:
            return RiskLevel.MEDIUM
        else:
            return RiskLevel.LOW

    def _determine_decision(self, score: int) -> str:
        """Map numerical score to policy decision string (ALLOW, REQUIRE_APPROVAL, BLOCK)."""
        if score >= self.config.block_threshold:
            return "BLOCK"
        elif score >= self.config.approval_threshold:
            return "REQUIRE_APPROVAL"
        else:
            return "ALLOW"

    def _generate_explanation(
        self,
        score: int,
        level: RiskLevel,
        factors: List[RiskContributingFactor]
    ) -> str:
        """Generate human-readable summary of score and top risk factors."""
        if not factors:
            return f"Low contextual risk ({score}/100 - {level.value}): Normal tool invocation within standard parameters."

        # Sort factors by highest score_delta
        sorted_factors = sorted(factors, key=lambda f: f.score_delta, reverse=True)
        top_factors = sorted_factors[:3]

        bullet_points = [
            f"{f.title} (+{f.score_delta}): {f.description}"
            for f in top_factors
        ]
        summary = "; ".join(bullet_points)
        remaining = len(factors) - len(top_factors)
        if remaining > 0:
            summary += f"; and {remaining} other factor{'s' if remaining > 1 else ''}."

        return f"Contextual risk score is {score}/100 ({level.value}). Contributing factors: {summary}"


# Global singleton instance
risk_engine = ContextualRiskEngine()


def get_risk_engine() -> ContextualRiskEngine:
    """Retrieve global singleton risk engine instance."""
    return risk_engine
