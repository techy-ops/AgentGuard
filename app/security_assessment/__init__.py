"""AgentGuard Automated Security Assessment Engine package (Phase 3.2)."""

from app.security_assessment.models import (
    AssessmentCategory,
    AssessmentOutcome,
    ScenarioSeverity,
    ScenarioType,
    AssessmentScenario,
    ScenarioExecutionResult,
    VulnerabilityFinding,
    AssessmentMetrics,
    AssessmentReport,
)
from app.security_assessment.fixtures import (
    PREDEFINED_SCENARIOS,
    get_all_scenarios,
    get_scenarios_by_category,
    get_scenario_by_id,
)
from app.security_assessment.evaluator import OutcomeEvaluator, outcome_evaluator
from app.security_assessment.runner import ScenarioRunner, scenario_runner
from app.security_assessment.metrics import MetricsCalculator, metrics_calculator
from app.security_assessment.engine import SecurityAssessmentEngine, assessment_engine

__all__ = [
    # Models
    "AssessmentCategory",
    "AssessmentOutcome",
    "ScenarioSeverity",
    "ScenarioType",
    "AssessmentScenario",
    "ScenarioExecutionResult",
    "VulnerabilityFinding",
    "AssessmentMetrics",
    "AssessmentReport",
    # Fixtures
    "PREDEFINED_SCENARIOS",
    "get_all_scenarios",
    "get_scenarios_by_category",
    "get_scenario_by_id",
    # Components
    "OutcomeEvaluator",
    "outcome_evaluator",
    "ScenarioRunner",
    "scenario_runner",
    "MetricsCalculator",
    "metrics_calculator",
    "SecurityAssessmentEngine",
    "assessment_engine",
]
