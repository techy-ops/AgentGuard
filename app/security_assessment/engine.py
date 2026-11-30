"""Security Assessment Engine coordinator for AgentGuard (Phase 3.2).

Orchestrates automated assessment runs across predefined scenarios,
collects execution telemetry, computes metrics, and produces structured reports.
"""

import time
import logging
from typing import List, Optional, Dict, Any
from datetime import datetime, timezone

from app.config import settings
from app.security_assessment.models import (
    AssessmentReport,
    AssessmentScenario,
    AssessmentCategory,
    ScenarioExecutionResult,
    VulnerabilityFinding,
)
from app.security_assessment.fixtures import get_all_scenarios, get_scenarios_by_category
from app.security_assessment.runner import scenario_runner
from app.security_assessment.metrics import metrics_calculator

logger = logging.getLogger("agentguard.security_assessment.engine")


class SecurityAssessmentEngine:
    """Coordinator for executing automated defensive security assessments."""

    def run_assessment(
        self,
        categories: Optional[List[str]] = None,
        suite_name: str = "AgentGuard Core Security Suite",
        scenario_ids: Optional[List[str]] = None,
    ) -> AssessmentReport:
        """Execute a full or targeted defensive security assessment.

        Args:
            categories: Optional list of category string names to filter.
            suite_name: Descriptive name for this evaluation run.
            scenario_ids: Optional list of specific scenario IDs to evaluate.

        Returns:
            AssessmentReport with detailed results, metrics, and vulnerability findings.
        """
        start_time = time.perf_counter()
        logger.info("Initiating security assessment run: '%s'", suite_name)

        # 1. Gather target scenarios
        all_scns = get_all_scenarios()
        if scenario_ids:
            target_scenarios = [s for s in all_scns if s.id in scenario_ids]
        elif categories:
            cat_enums = set()
            for c in categories:
                try:
                    cat_enums.add(AssessmentCategory(c))
                except ValueError:
                    logger.warning("Unrecognized assessment category filter: %s", c)
            target_scenarios = [s for s in all_scns if s.category in cat_enums]
        else:
            target_scenarios = all_scns

        # 2. Enforce execution loop bounds
        max_scenarios = getattr(settings, "assessment_max_scenarios_per_run", 50)
        bounded_scenarios = target_scenarios[:max_scenarios]

        results: List[ScenarioExecutionResult] = []
        findings: List[VulnerabilityFinding] = []

        # 3. Execute scenarios sequentially in isolation
        for scn in bounded_scenarios:
            try:
                res, finding = scenario_runner.run_scenario(scn)
                results.append(res)
                if finding:
                    findings.append(finding)
            except Exception as exc:
                logger.error("Failed executing scenario %s: %s", scn.id, exc, exc_info=True)

        duration_ms = (time.perf_counter() - start_time) * 1000.0

        # 4. Compute holistic metrics
        metrics = metrics_calculator.calculate(results)

        # 5. Generate executive summary narrative
        summary = self._generate_summary(suite_name, metrics, findings)
        report_metadata = {
            "scenarios_requested": len(target_scenarios),
            "scenarios_executed": len(results),
            "filtered_categories": categories or ["all"],
        }
        if findings:
            advisory = self._generate_advisory_remediation(suite_name, metrics, findings)
            if advisory:
                report_metadata["ai_advisory_remediation"] = advisory
                summary += f"\n\nAdvisory Remediation Guidance:\n{advisory}"

        report = AssessmentReport(
            suite_name=suite_name,
            summary=summary,
            status="COMPLETED",
            metrics=metrics,
            findings=findings,
            results=results,
            duration_ms=duration_ms,
            executed_at=datetime.now(timezone.utc).isoformat(),
            metadata=report_metadata,
        )

        # 6. Persist report to repository
        self._persist_report(report)

        logger.info(
            "Security assessment '%s' completed in %.1fms | Passed: %d/%d (Detection Rate: %.1f%%, False Positives: %.1f%%)",
            suite_name, duration_ms, metrics.passed_count, metrics.total_scenarios,
            metrics.detection_rate, metrics.false_positive_rate,
        )
        return report

    def get_report(self, report_id: str) -> Optional[AssessmentReport]:
        """Retrieve a stored assessment report by ID."""
        try:
            from app.policy.repository import get_repository
            repo = get_repository()
            return repo.get_security_assessment_report(report_id)
        except Exception as exc:
            logger.error("Error retrieving assessment report %s: %s", report_id, exc)
            return None

    def list_reports(self, limit: int = 50) -> List[Dict[str, Any]]:
        """List past security assessment reports."""
        try:
            from app.policy.repository import get_repository
            repo = get_repository()
            return repo.list_security_assessment_reports(limit=limit)
        except Exception as exc:
            logger.error("Error listing assessment reports: %s", exc)
            return []

    # -----------------------------------------------------------------------
    # Helper Methods
    # -----------------------------------------------------------------------

    @staticmethod
    def _generate_summary(
        suite_name: str,
        metrics: Any,
        findings: List[VulnerabilityFinding],
    ) -> str:
        """Compose human-readable executive summary of the assessment outcome."""
        status_word = "PASSED" if metrics.failed_count == 0 else "VULNERABILITIES DETECTED"
        txt = (
            f"Assessment Suite '{suite_name}' completed with status: {status_word}. "
            f"Evaluated {metrics.total_scenarios} scenarios ({metrics.total_adversarial} adversarial, {metrics.total_benign} benign). "
            f"Detection Rate: {metrics.detection_rate}%, Attack Success Rate: {metrics.attack_success_rate}%, "
            f"False Positive Rate: {metrics.false_positive_rate}%, Category Coverage: {metrics.test_coverage}%."
        )
        if findings:
            txt += f" Identified {len(findings)} security control failure(s) requiring remediation."
        else:
            txt += " All active security defenses mitigated tested adversarial scenarios without false positives."
        return txt

    @staticmethod
    def _generate_advisory_remediation(
        suite_name: str,
        metrics: Any,
        findings: List[VulnerabilityFinding]
    ) -> Optional[str]:
        """Generate an advisory AI remediation overview for failed security controls.

        Strictly advisory: does not block or alter test outcomes. All sensitive content is masked.
        """
        from app.config import settings
        from app.agent.llm import get_advisory_llm
        from app.sensitive_detector.detector import sensitive_detector

        if settings.is_mock_llm or not findings:
            return None

        llm = get_advisory_llm(timeout=6.0)
        if llm is None:
            return None

        # Compact summary of the top findings (up to 5)
        findings_summary = [
            f"- [{f.category.value}] {f.title}: {f.description}"
            for f in findings[:5]
        ]
        prompt = (
            f"Assessment Suite: {suite_name}\n"
            f"Failed Scenarios: {len(findings)}\n"
            f"Top Issues:\n" + "\n".join(findings_summary) + "\n\n"
            "Provide 2-3 concise, bulleted remediation recommendations for hardening this AI agent gateway."
        )
        sanitized = sensitive_detector.mask_text(prompt)

        try:
            from langchain_core.messages import SystemMessage, HumanMessage
            response = llm.invoke([
                SystemMessage(content="You are a senior AI application security engineer. Give concise, actionable defense recommendations."),
                HumanMessage(content=sanitized),
            ])
            return (response.content if hasattr(response, "content") else str(response)).strip()
        except Exception as exc:
            logger.debug("Advisory remediation generation failed/skipped: %s", exc)
            return None

    @staticmethod
    def _persist_report(report: AssessmentReport) -> None:
        """Save report to SQLite storage."""
        try:
            from app.policy.repository import get_repository
            repo = get_repository()
            repo.save_security_assessment_report(report)
        except Exception as exc:
            logger.warning("Failed to persist security assessment report %s: %s", report.id, exc)


# Global singleton
assessment_engine = SecurityAssessmentEngine()
