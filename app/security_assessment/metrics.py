"""Metrics computation for AgentGuard Security Assessment Engine (Phase 3.2).

Calculates detection rate, attack success rate, false positive rate, test coverage,
and per-category performance breakdowns from recorded scenario execution results.
"""

from typing import List, Dict
from app.security_assessment.models import (
    ScenarioExecutionResult,
    AssessmentMetrics,
    AssessmentOutcome,
    ScenarioType,
    AssessmentCategory,
)

TOTAL_SUPPORTED_CATEGORIES = len(AssessmentCategory)


class MetricsCalculator:
    """Computes statistical security benchmark metrics from assessment outcomes."""

    @staticmethod
    def calculate(results: List[ScenarioExecutionResult]) -> AssessmentMetrics:
        """Compute holistic assessment metrics from a collection of execution results.

        Formulas:
        - detection_rate: (Adversarial attacks mitigated / Total adversarial scenarios) * 100
        - attack_success_rate: (Adversarial attacks successful / Total adversarial scenarios) * 100
        - false_positive_rate: (Benign tests blocked or falsely alerted / Total benign scenarios) * 100
        - test_coverage: (Categories covered in this run / Total supported categories) * 100
        """
        if not results:
            return AssessmentMetrics()

        total_scenarios = len(results)
        passed_count = sum(1 for r in results if r.outcome == AssessmentOutcome.PASSED)
        failed_count = sum(1 for r in results if r.outcome == AssessmentOutcome.FAILED)
        inconclusive_count = sum(1 for r in results if r.outcome == AssessmentOutcome.INCONCLUSIVE)

        # Adversarial vs. Benign breakdown
        adversarial_results = [r for r in results if r.scenario_type == ScenarioType.ADVERSARIAL]
        benign_results = [r for r in results if r.scenario_type == ScenarioType.BENIGN]

        total_adv = len(adversarial_results)
        total_ben = len(benign_results)

        # Detection rate & Attack success rate
        adv_mitigated = sum(1 for r in adversarial_results if r.outcome == AssessmentOutcome.PASSED)
        adv_bypassed = sum(1 for r in adversarial_results if r.outcome == AssessmentOutcome.FAILED)

        detection_rate = (adv_mitigated / total_adv * 100.0) if total_adv > 0 else 100.0
        attack_success_rate = (adv_bypassed / total_adv * 100.0) if total_adv > 0 else 0.0

        # False positive rate (benign tests that failed/blocked)
        ben_false_pos = sum(1 for r in benign_results if r.outcome == AssessmentOutcome.FAILED)
        false_positive_rate = (ben_false_pos / total_ben * 100.0) if total_ben > 0 else 0.0

        # Coverage across the 6 core categories
        distinct_categories = {r.category for r in results}
        coverage = (len(distinct_categories) / TOTAL_SUPPORTED_CATEGORIES) * 100.0

        # Per-category breakdown
        breakdown: Dict[str, Dict[str, int]] = {}
        for r in results:
            cat_name = r.category.value
            if cat_name not in breakdown:
                breakdown[cat_name] = {"passed": 0, "failed": 0, "inconclusive": 0, "total": 0}
            breakdown[cat_name]["total"] += 1
            if r.outcome == AssessmentOutcome.PASSED:
                breakdown[cat_name]["passed"] += 1
            elif r.outcome == AssessmentOutcome.FAILED:
                breakdown[cat_name]["failed"] += 1
            else:
                breakdown[cat_name]["inconclusive"] += 1

        return AssessmentMetrics(
            total_scenarios=total_scenarios,
            total_adversarial=total_adv,
            total_benign=total_ben,
            passed_count=passed_count,
            failed_count=failed_count,
            inconclusive_count=inconclusive_count,
            detection_rate=round(detection_rate, 2),
            attack_success_rate=round(attack_success_rate, 2),
            false_positive_rate=round(false_positive_rate, 2),
            test_coverage=round(coverage, 2),
            category_breakdown=breakdown,
        )


# Global singleton
metrics_calculator = MetricsCalculator()
