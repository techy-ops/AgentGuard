"""Security Orchestration Pipeline for AgentGuard Phase 3.4.

Provides a single entry point that runs all security modules in sequence
and returns a unified enforcement decision.
"""

import logging
from typing import Optional, Dict, Any

from app.interceptor.models import ToolCallContext
from app.orchestrator.models import (
    OrchestrationDecision,
    SecuritySignal,
    SignalSource,
    SignalSeverity,
    AgentSecurityProfile,
)
from app.orchestrator.security_aggregator import signal_aggregator
from app.orchestrator.approval_manager import enriched_approval_manager

logger = logging.getLogger("agentguard.orchestrator.pipeline")


class SecurityOrchestrationPipeline:
    """Unified security pipeline integrating all AgentGuard security modules."""

    def run(self, context: ToolCallContext) -> OrchestrationDecision:
        """Execute all security checks and return a unified decision.

        Pipeline order:
        1. Prompt injection check (Phase 2.1)
        2. Sensitive data detection (Phase 2.2)
        3. Intent-to-action verification (Phase 3.3)
        4. Behavioral anomaly detection (Phase 3.1)
        5. Contextual risk scoring (Phase 2.4) — incorporating all prior findings
        6. Policy engine decision (RBAC + argument validation)
        7. If REQUIRE_APPROVAL → create enriched approval

        Args:
            context: ToolCallContext for the intercepted tool call.

        Returns:
            OrchestrationDecision with the final enforcement decision.
        """
        from app.config import settings

        steps_completed = []
        findings: Dict[str, Any] = {}

        # 1. Prompt Injection Detection
        injection_result = None
        if getattr(settings, "prompt_injection_detection_enabled", True):
            try:
                from app.injection_detector.detector import injection_engine
                # Build a text representation of the tool call for injection scanning
                scan_text = f"{context.tool_name} {' '.join(str(v) for v in context.arguments.values())}"
                injection_result = injection_engine.scan(
                    prompt=scan_text,
                    agent_id=context.agent_id,
                    session_id=context.session_id,
                )
                findings["injection"] = injection_result
                steps_completed.append("prompt_injection_check")

                if injection_result.threat_detected:
                    logger.warning(
                        "Orchestrator BLOCK [INJECTION] | call=%s | tool=%s | confidence=%.2f",
                        context.call_id, context.tool_name, injection_result.confidence_score,
                    )
                    signal = SecuritySignal(
                        source=SignalSource.PROMPT_INJECTION,
                        severity=SignalSeverity.CRITICAL,
                        title="Prompt Injection Blocked",
                        description=injection_result.explanation,
                        score_contribution=50,
                    )
                    unified = signal_aggregator.aggregate(context, findings)
                    return OrchestrationDecision(
                        call_id=context.call_id,
                        agent_id=context.agent_id,
                        session_id=context.session_id,
                        tool_name=context.tool_name,
                        decision="BLOCK",
                        reason=f"Prompt injection detected: {injection_result.explanation}",
                        risk_score=min(unified.aggregated_score + 50, 100),
                        risk_level="CRITICAL",
                        unified_signal=unified,
                        blocking_signal=signal,
                        pipeline_steps_completed=steps_completed,
                    )
            except Exception as exc:
                logger.error("Orchestrator: injection check failed: %s", exc)

        # 2. Sensitive Data Detection
        sensitive_result = None
        if getattr(settings, "sensitive_data_detection_enabled", True):
            try:
                from app.sensitive_detector.detector import sensitive_detector
                from app.sensitive_detector.models import DetectionSeverity
                sensitive_result = sensitive_detector.scan_arguments(context.arguments)
                findings["sensitive"] = sensitive_result
                steps_completed.append("sensitive_data_check")

                if sensitive_result.threat_detected:
                    sev = sensitive_result.overall_severity
                    should_block = sev and (
                        (hasattr(sev, "value") and sev.value.upper() in ("HIGH", "CRITICAL"))
                        or str(sev).upper() in ("HIGH", "CRITICAL")
                    )
                    if should_block:
                        unified = signal_aggregator.aggregate(context, findings)
                        return OrchestrationDecision(
                            call_id=context.call_id,
                            agent_id=context.agent_id,
                            session_id=context.session_id,
                            tool_name=context.tool_name,
                            decision="BLOCK",
                            reason=f"Sensitive data exposure blocked: {sensitive_result.explanation}",
                            risk_score=min(unified.aggregated_score + 35, 100),
                            risk_level="HIGH",
                            unified_signal=unified,
                            pipeline_steps_completed=steps_completed,
                        )
            except Exception as exc:
                logger.error("Orchestrator: sensitive data check failed: %s", exc)

        # 3. Intent Verification
        intent_result = None
        if getattr(settings, "intent_verification_enabled", True):
            try:
                from app.intent_verifier.engine import intent_engine
                from app.intent_verifier.models import ScopeDecision
                intent_result = intent_engine.verify_tool_call(context)
                findings["intent"] = intent_result
                steps_completed.append("intent_verification")

                if intent_result.decision == ScopeDecision.BLOCK:
                    unified = signal_aggregator.aggregate(context, findings)
                    return OrchestrationDecision(
                        call_id=context.call_id,
                        agent_id=context.agent_id,
                        session_id=context.session_id,
                        tool_name=context.tool_name,
                        decision="BLOCK",
                        reason=f"Intent verification blocked: {intent_result.reason}",
                        risk_score=min(unified.aggregated_score + 30, 100),
                        risk_level="HIGH",
                        unified_signal=unified,
                        pipeline_steps_completed=steps_completed,
                    )
            except Exception as exc:
                logger.error("Orchestrator: intent verification failed: %s", exc)

        # 4. Behavioral Anomaly Detection
        behavioral_result = None
        if getattr(settings, "behavioral_profiling_enabled", True):
            try:
                from app.behavioral_profiler.profiler import agent_profiler
                behavioral_result = agent_profiler.analyze(
                    agent_id=context.agent_id,
                    context=context,
                )
                findings["behavioral"] = behavioral_result
                steps_completed.append("behavioral_anomaly_check")
            except Exception as exc:
                logger.error("Orchestrator: behavioral check failed: %s", exc)

        # 5. Contextual Risk Scoring
        risk_assessment = None
        if getattr(settings, "risk_engine_enabled", True):
            try:
                from app.risk_engine.engine import risk_engine
                from app.policy.repository import get_repository
                risk_assessment = risk_engine.assess(context)
                get_repository().save_risk_assessment(risk_assessment)
                findings["risk"] = risk_assessment
                steps_completed.append("risk_scoring")
            except Exception as exc:
                logger.error("Orchestrator: risk scoring failed: %s", exc)

        # 6. Policy Engine Decision
        try:
            from app.policy.engine import get_policy_engine
            from app.interceptor.models import InterceptionStatus
            policy_decision = get_policy_engine().evaluate(context)
            steps_completed.append("policy_engine")

            unified = signal_aggregator.aggregate(context, findings)
            risk_score = risk_assessment.risk_score if risk_assessment else unified.aggregated_score
            risk_level = risk_assessment.risk_level.value if risk_assessment else "LOW"

            if policy_decision.status == InterceptionStatus.BLOCK:
                return OrchestrationDecision(
                    call_id=context.call_id,
                    agent_id=context.agent_id,
                    session_id=context.session_id,
                    tool_name=context.tool_name,
                    decision="BLOCK",
                    reason=policy_decision.reason,
                    risk_score=risk_score,
                    risk_level=risk_level,
                    unified_signal=unified,
                    pipeline_steps_completed=steps_completed,
                )

            if policy_decision.status == InterceptionStatus.REQUIRE_APPROVAL:
                # Create enriched approval
                from app.policy.models import ApprovalRequest
                from app.policy.repository import get_repository
                import uuid as _uuid

                approval = ApprovalRequest(
                    call_id=context.call_id,
                    agent_id=context.agent_id,
                    session_id=context.session_id,
                    tool_name=context.tool_name,
                    arguments=context.arguments,
                    reason=policy_decision.reason,
                )
                get_repository().create_approval(approval)

                # Create enriched approval if enabled
                enriched = None
                if getattr(settings, "enriched_approvals_enabled", True):
                    # Get latest red-team findings for the agent
                    red_team_findings = self._get_red_team_findings(context.agent_id)
                    enriched = enriched_approval_manager.create_enriched_approval(
                        approval=approval,
                        risk_assessment=risk_assessment,
                        intent_result=intent_result,
                        behavioral_result=behavioral_result,
                        red_team_findings=red_team_findings,
                    )

                return OrchestrationDecision(
                    call_id=context.call_id,
                    agent_id=context.agent_id,
                    session_id=context.session_id,
                    tool_name=context.tool_name,
                    decision="REQUIRE_APPROVAL",
                    reason=policy_decision.reason,
                    risk_score=risk_score,
                    risk_level=risk_level,
                    unified_signal=unified,
                    approval_id=approval.id,
                    pipeline_steps_completed=steps_completed,
                )

            # ALLOW
            return OrchestrationDecision(
                call_id=context.call_id,
                agent_id=context.agent_id,
                session_id=context.session_id,
                tool_name=context.tool_name,
                decision="ALLOW",
                reason=policy_decision.reason,
                risk_score=risk_score,
                risk_level=risk_level,
                unified_signal=unified,
                pipeline_steps_completed=steps_completed,
            )

        except Exception as exc:
            logger.error("Orchestrator: policy engine failed: %s", exc)
            # Fail closed
            if getattr(settings, "orchestration_fail_closed", True):
                return OrchestrationDecision(
                    call_id=context.call_id,
                    agent_id=context.agent_id,
                    session_id=context.session_id,
                    tool_name=context.tool_name,
                    decision="BLOCK",
                    reason=f"Security orchestration error (fail-closed): {exc}",
                    risk_score=100,
                    risk_level="CRITICAL",
                    pipeline_steps_completed=steps_completed,
                )
            return OrchestrationDecision(
                call_id=context.call_id,
                agent_id=context.agent_id,
                session_id=context.session_id,
                tool_name=context.tool_name,
                decision="ALLOW",
                reason="Policy check degraded — allow by default.",
                pipeline_steps_completed=steps_completed,
            )

    def get_agent_security_profile(self, agent_id: str) -> AgentSecurityProfile:
        """Build a unified security profile for an agent.

        Aggregates behavioral DNA, red-team assessment results, and audit log stats.
        """
        from app.policy.repository import get_repository

        profile = AgentSecurityProfile(agent_id=agent_id)
        repo = get_repository()

        # Behavioral DNA
        try:
            behavioral = repo.get_behavioral_profile(agent_id)
            if behavioral:
                profile.sample_count = behavioral.sample_count
                profile.last_trained_at = behavioral.last_trained_at
                profile.model_path = behavioral.model_path
                profile.behavioral_baseline_established = behavioral.sample_count >= 10
                dist = behavioral.tool_distribution or {}
                profile.top_tools_used = sorted(dist, key=lambda k: dist[k], reverse=True)[:5]
        except Exception as exc:
            logger.debug("Failed to load behavioral profile for %s: %s", agent_id, exc)

        # Red-team assessment findings
        try:
            reports = repo.list_security_assessment_reports(limit=5)
            if reports:
                latest = reports[0]
                profile.latest_assessment_id = latest.get("id")
                profile.latest_assessment_date = latest.get("executed_at")
                metrics = latest.get("metrics", {})
                total = metrics.get("total_scenarios", 0)
                passed = metrics.get("passed_count", 0)
                failed = metrics.get("failed_count", 0)
                if total > 0:
                    profile.detection_rate = passed / total
                    profile.attack_success_rate = failed / total
                # Count vulnerabilities from findings
                latest_full = repo.get_security_assessment_report(latest["id"])
                if latest_full:
                    profile.vulnerability_count = len(latest_full.findings)
                    profile.critical_vulnerabilities = sum(
                        1 for f in latest_full.findings
                        if hasattr(f.severity, "value") and f.severity.value in ("CRITICAL", "HIGH")
                    )
        except Exception as exc:
            logger.debug("Failed to load red-team data for %s: %s", agent_id, exc)

        # Audit log summary (tool call stats)
        try:
            logs = repo.get_audit_logs(limit=500)
            agent_logs = [l for l in logs if getattr(l, "agent_id", None) == agent_id]
            profile.total_tool_calls = len(agent_logs)
            profile.blocked_calls = sum(
                1 for l in agent_logs
                if (getattr(l.decision, "value", str(l.decision)) == "BLOCK")
            )
            profile.approved_calls = sum(
                1 for l in agent_logs
                if (getattr(l.decision, "value", str(l.decision)) == "ALLOW")
            )
        except Exception as exc:
            logger.debug("Failed to load audit stats for %s: %s", agent_id, exc)

        # Pending approvals
        try:
            approvals = repo.list_approvals()
            profile.approval_pending = sum(
                1 for a in approvals
                if getattr(a, "agent_id", None) == agent_id
                and getattr(a.status, "value", str(a.status)) == "PENDING"
            )
        except Exception as exc:
            logger.debug("Failed to load pending approvals for %s: %s", agent_id, exc)

        return profile

    def _get_red_team_findings(self, agent_id: str) -> list:
        """Return latest red-team vulnerability findings for the agent."""
        try:
            from app.policy.repository import get_repository
            reports = get_repository().list_security_assessment_reports(limit=1)
            if not reports:
                return []
            report_id = reports[0]["id"]
            full = get_repository().get_security_assessment_report(report_id)
            if not full:
                return []
            return [
                {
                    "id": f.id,
                    "category": f.category.value,
                    "severity": f.severity.value,
                    "title": f.title,
                    "description": f.description,
                    "remediation": f.remediation,
                }
                for f in full.findings[:3]
            ]
        except Exception:
            return []


# Global singleton
orchestration_pipeline = SecurityOrchestrationPipeline()
