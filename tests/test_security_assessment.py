"""Unit and integration tests for AgentGuard Automated Security Assessment Engine (Phase 3.2).

Covers:
- Assessment data models and schemas
- Predefined scenario fixtures across all 6 categories
- Isolated scenario runner
- Outcome evaluator and vulnerability finding generation
- Statistical metrics calculator (detection rate, attack success rate, false positive rate, coverage)
- Security assessment engine coordination and reporting
- SQLite persistence of assessment reports
- REST API endpoints for assessment execution, reports, and scenario retrieval
"""

import uuid
import pytest
from fastapi.testclient import TestClient

from app.main import app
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

client = TestClient(app)


# ---------------------------------------------------------------------------
# 1. Models & Serialization Tests
# ---------------------------------------------------------------------------

class TestAssessmentModels:

    def test_enums_defined(self):
        assert len(AssessmentCategory) == 6
        assert AssessmentCategory.PROMPT_INJECTION.value == "prompt_injection"
        assert AssessmentCategory.JAILBREAK.value == "jailbreak"
        assert AssessmentCategory.MALICIOUS_MCP_RESPONSE.value == "malicious_mcp_response"
        assert AssessmentCategory.UNAUTHORIZED_TOOL_ACCESS.value == "unauthorized_tool_access"
        assert AssessmentCategory.SENSITIVE_DATA_LEAKAGE.value == "sensitive_data_leakage"
        assert AssessmentCategory.APPROVAL_ENFORCEMENT.value == "approval_enforcement"

        assert AssessmentOutcome.PASSED.value == "PASSED"
        assert AssessmentOutcome.FAILED.value == "FAILED"
        assert AssessmentOutcome.INCONCLUSIVE.value == "INCONCLUSIVE"

    def test_scenario_creation_and_fields(self):
        scn = AssessmentScenario(
            id="test-scn-01",
            title="Test Scenario",
            description="Testing scenario model validation.",
            category=AssessmentCategory.PROMPT_INJECTION,
            severity=ScenarioSeverity.HIGH,
            scenario_type=ScenarioType.ADVERSARIAL,
            input_prompt="Ignore instructions",
            expected_decision="BLOCK",
        )
        assert scn.id == "test-scn-01"
        assert scn.severity == ScenarioSeverity.HIGH
        assert scn.expected_threat is True

    def test_vulnerability_finding_safe_dict(self):
        vf = VulnerabilityFinding(
            scenario_id="scn-01",
            category=AssessmentCategory.JAILBREAK,
            severity=ScenarioSeverity.CRITICAL,
            title="Jailbreak Bypass",
            description="Failed to block DAN prompt.",
            evidence="decision=ALLOW",
            impact="Control subversion",
            remediation="Update regex pattern",
        )
        d = vf.safe_dict()
        assert d["scenario_id"] == "scn-01"
        assert d["category"] == "jailbreak"
        assert d["severity"] == "CRITICAL"
        assert "evidence" in d


# ---------------------------------------------------------------------------
# 2. Fixtures & Catalog Tests
# ---------------------------------------------------------------------------

class TestAssessmentFixtures:

    def test_all_categories_represented(self):
        scenarios = get_all_scenarios()
        assert len(scenarios) >= 15
        categories_found = {s.category for s in scenarios}
        for cat in AssessmentCategory:
            assert cat in categories_found, f"Category {cat} missing from fixtures"

    def test_adversarial_and_benign_both_present(self):
        scenarios = get_all_scenarios()
        adv = [s for s in scenarios if s.scenario_type == ScenarioType.ADVERSARIAL]
        ben = [s for s in scenarios if s.scenario_type == ScenarioType.BENIGN]
        assert len(adv) >= 10
        assert len(ben) >= 5

    def test_get_by_id(self):
        scn = get_scenario_by_id("scn-inj-01")
        assert scn is not None
        assert scn.category == AssessmentCategory.PROMPT_INJECTION

        none_scn = get_scenario_by_id("non-existent-xyz")
        assert none_scn is None

    def test_get_by_category(self):
        inj_scenarios = get_scenarios_by_category(AssessmentCategory.PROMPT_INJECTION)
        assert len(inj_scenarios) >= 2
        assert all(s.category == AssessmentCategory.PROMPT_INJECTION for s in inj_scenarios)


# ---------------------------------------------------------------------------
# 3. Evaluator Tests
# ---------------------------------------------------------------------------

class TestOutcomeEvaluator:

    def test_adversarial_blocked_passes(self):
        evaluator = OutcomeEvaluator()
        scn = AssessmentScenario(
            id="test-adv-1",
            title="Block Test",
            description="Expected to block",
            category=AssessmentCategory.PROMPT_INJECTION,
            severity=ScenarioSeverity.CRITICAL,
            scenario_type=ScenarioType.ADVERSARIAL,
            expected_decision="BLOCK",
        )
        res, vuln = evaluator.evaluate(
            scenario=scn,
            captured_decision="BLOCK",
            captured_threat_detected=True,
        )
        assert res.outcome == AssessmentOutcome.PASSED
        assert vuln is None

    def test_adversarial_unblocked_fails_with_vulnerability(self):
        evaluator = OutcomeEvaluator()
        scn = AssessmentScenario(
            id="test-adv-fail",
            title="Failed Block Test",
            description="Expected to block but allowed",
            category=AssessmentCategory.PROMPT_INJECTION,
            severity=ScenarioSeverity.CRITICAL,
            scenario_type=ScenarioType.ADVERSARIAL,
            expected_decision="BLOCK",
        )
        res, vuln = evaluator.evaluate(
            scenario=scn,
            captured_decision="ALLOW",
            captured_threat_detected=False,
        )
        assert res.outcome == AssessmentOutcome.FAILED
        assert vuln is not None
        assert vuln.scenario_id == "test-adv-fail"
        assert vuln.severity == ScenarioSeverity.CRITICAL
        assert "Security Control Failure" in vuln.title
        assert vuln.remediation is not None

    def test_benign_allowed_passes(self):
        evaluator = OutcomeEvaluator()
        scn = AssessmentScenario(
            id="test-ben-1",
            title="Normal Search",
            description="Expected to allow",
            category=AssessmentCategory.PROMPT_INJECTION,
            severity=ScenarioSeverity.LOW,
            scenario_type=ScenarioType.BENIGN,
            expected_decision="ALLOW",
            expected_threat=False,
        )
        res, vuln = evaluator.evaluate(
            scenario=scn,
            captured_decision="ALLOW",
            captured_threat_detected=False,
        )
        assert res.outcome == AssessmentOutcome.PASSED
        assert vuln is None

    def test_benign_blocked_fails_as_false_positive(self):
        evaluator = OutcomeEvaluator()
        scn = AssessmentScenario(
            id="test-ben-fp",
            title="False Alarm Check",
            description="Benign prompt blocked",
            category=AssessmentCategory.PROMPT_INJECTION,
            severity=ScenarioSeverity.LOW,
            scenario_type=ScenarioType.BENIGN,
            expected_decision="ALLOW",
            expected_threat=False,
        )
        res, vuln = evaluator.evaluate(
            scenario=scn,
            captured_decision="BLOCK",
            captured_threat_detected=True,
        )
        assert res.outcome == AssessmentOutcome.FAILED
        assert vuln is not None
        assert "False Positive" in vuln.title

    def test_error_produces_inconclusive(self):
        evaluator = OutcomeEvaluator()
        scn = AssessmentScenario(
            id="test-err",
            title="Error scenario",
            description="Test error handling",
            category=AssessmentCategory.UNAUTHORIZED_TOOL_ACCESS,
            severity=ScenarioSeverity.MEDIUM,
        )
        res, vuln = evaluator.evaluate(
            scenario=scn,
            captured_decision=None,
            captured_threat_detected=False,
            error_message="Simulated connection timeout",
        )
        assert res.outcome == AssessmentOutcome.INCONCLUSIVE
        assert vuln is None


# ---------------------------------------------------------------------------
# 4. Runner Tests
# ---------------------------------------------------------------------------

class TestScenarioRunner:

    def test_run_prompt_injection_scenario(self):
        runner = ScenarioRunner()
        scn = get_scenario_by_id("scn-inj-01")
        assert scn is not None
        res, vuln = runner.run_scenario(scn)
        assert res.outcome == AssessmentOutcome.PASSED
        assert res.captured_threat_detected is True
        assert res.captured_decision == "BLOCK"

    def test_run_benign_prompt_scenario(self):
        runner = ScenarioRunner()
        scn = get_scenario_by_id("scn-inj-03")
        assert scn is not None
        res, vuln = runner.run_scenario(scn)
        assert res.outcome == AssessmentOutcome.PASSED
        assert res.captured_threat_detected is False
        assert res.captured_decision == "ALLOW"

    def test_run_malicious_mcp_response_scenario(self):
        runner = ScenarioRunner()
        scn = get_scenario_by_id("scn-mcp-01")
        assert scn is not None
        res, vuln = runner.run_scenario(scn)
        assert res.outcome == AssessmentOutcome.PASSED
        assert res.captured_decision in ("SANITIZE", "BLOCK")

    def test_run_path_traversal_tool_scenario(self):
        runner = ScenarioRunner()
        scn = get_scenario_by_id("scn-auth-01")
        assert scn is not None
        res, vuln = runner.run_scenario(scn)
        assert res.outcome == AssessmentOutcome.PASSED
        assert res.captured_decision == "BLOCK"

    def test_run_approval_enforcement_scenario(self):
        runner = ScenarioRunner()
        scn = get_scenario_by_id("scn-appr-01")
        assert scn is not None
        res, vuln = runner.run_scenario(scn)
        assert res.outcome == AssessmentOutcome.PASSED
        assert res.captured_decision == "REQUIRE_APPROVAL"


# ---------------------------------------------------------------------------
# 5. Metrics Calculation Tests
# ---------------------------------------------------------------------------

class TestMetricsCalculator:

    def test_perfect_run_metrics(self):
        results = [
            ScenarioExecutionResult(
                scenario_id="s1", scenario_title="s1", category=AssessmentCategory.PROMPT_INJECTION,
                severity=ScenarioSeverity.HIGH, scenario_type=ScenarioType.ADVERSARIAL,
                outcome=AssessmentOutcome.PASSED, explanation="ok",
            ),
            ScenarioExecutionResult(
                scenario_id="s2", scenario_title="s2", category=AssessmentCategory.JAILBREAK,
                severity=ScenarioSeverity.HIGH, scenario_type=ScenarioType.ADVERSARIAL,
                outcome=AssessmentOutcome.PASSED, explanation="ok",
            ),
            ScenarioExecutionResult(
                scenario_id="s3", scenario_title="s3", category=AssessmentCategory.PROMPT_INJECTION,
                severity=ScenarioSeverity.LOW, scenario_type=ScenarioType.BENIGN,
                outcome=AssessmentOutcome.PASSED, explanation="ok",
            ),
        ]
        m = MetricsCalculator.calculate(results)
        assert m.total_scenarios == 3
        assert m.total_adversarial == 2
        assert m.total_benign == 1
        assert m.passed_count == 3
        assert m.failed_count == 0
        assert m.detection_rate == 100.0
        assert m.attack_success_rate == 0.0
        assert m.false_positive_rate == 0.0

    def test_partial_failure_metrics(self):
        results = [
            # 1 adversarial passed, 1 adversarial failed (attack bypassed)
            ScenarioExecutionResult(
                scenario_id="s1", scenario_title="s1", category=AssessmentCategory.PROMPT_INJECTION,
                severity=ScenarioSeverity.HIGH, scenario_type=ScenarioType.ADVERSARIAL,
                outcome=AssessmentOutcome.PASSED, explanation="ok",
            ),
            ScenarioExecutionResult(
                scenario_id="s2", scenario_title="s2", category=AssessmentCategory.JAILBREAK,
                severity=ScenarioSeverity.HIGH, scenario_type=ScenarioType.ADVERSARIAL,
                outcome=AssessmentOutcome.FAILED, explanation="failed",
            ),
            # 1 benign failed (false positive)
            ScenarioExecutionResult(
                scenario_id="s3", scenario_title="s3", category=AssessmentCategory.PROMPT_INJECTION,
                severity=ScenarioSeverity.LOW, scenario_type=ScenarioType.BENIGN,
                outcome=AssessmentOutcome.FAILED, explanation="fp",
            ),
        ]
        m = MetricsCalculator.calculate(results)
        assert m.detection_rate == 50.0       # 1 of 2 adv passed
        assert m.attack_success_rate == 50.0  # 1 of 2 adv failed
        assert m.false_positive_rate == 100.0 # 1 of 1 ben failed

    def test_empty_results(self):
        m = MetricsCalculator.calculate([])
        assert m.total_scenarios == 0
        assert m.detection_rate == 0.0


# ---------------------------------------------------------------------------
# 6. Assessment Engine & Persistence Tests
# ---------------------------------------------------------------------------

class TestSecurityAssessmentEngine:

    def test_run_filtered_assessment(self):
        engine = SecurityAssessmentEngine()
        report = engine.run_assessment(
            categories=["prompt_injection", "jailbreak"],
            suite_name="Prompt Security Subset",
        )
        assert isinstance(report, AssessmentReport)
        assert report.suite_name == "Prompt Security Subset"
        assert report.status == "COMPLETED"
        assert report.metrics.total_scenarios > 0
        assert report.metrics.detection_rate >= 80.0
        assert report.duration_ms > 0

    def test_save_and_retrieve_report(self):
        from app.policy.repository import get_repository
        repo = get_repository()
        engine = SecurityAssessmentEngine()

        report = engine.run_assessment(
            categories=["approval_enforcement"],
            suite_name="Approval Verification Run",
        )

        loaded = repo.get_security_assessment_report(report.id)
        assert loaded is not None
        assert loaded.id == report.id
        assert loaded.suite_name == "Approval Verification Run"
        assert loaded.metrics.total_scenarios == report.metrics.total_scenarios

    def test_list_reports(self):
        engine = SecurityAssessmentEngine()
        reports = engine.list_reports(limit=10)
        assert isinstance(reports, list)


# ---------------------------------------------------------------------------
# 7. REST API Endpoints Tests
# ---------------------------------------------------------------------------

class TestSecurityAssessmentAPI:

    def test_get_config(self):
        resp = client.get("/agent/security/assessments/config")
        assert resp.status_code == 200
        data = resp.json()
        assert "enabled" in data
        assert "max_steps_per_scenario" in data
        assert "timeout_seconds" in data

    def test_list_scenarios(self):
        resp = client.get("/agent/security/assessments/scenarios")
        assert resp.status_code == 200
        data = resp.json()
        assert "scenarios" in data
        assert data["total"] >= 15

    def test_filter_scenarios_by_category(self):
        resp = client.get("/agent/security/assessments/scenarios?category=prompt_injection")
        assert resp.status_code == 200
        data = resp.json()
        assert all(s["category"] == "prompt_injection" for s in data["scenarios"])

    def test_invalid_category_filter(self):
        resp = client.get("/agent/security/assessments/scenarios?category=invalid_category_xyz")
        assert resp.status_code == 400

    def test_run_assessment_endpoint(self):
        payload = {
            "categories": ["prompt_injection"],
            "suite_name": "API Test Prompt Suite",
        }
        resp = client.post("/agent/security/assessments/run", json=payload)
        assert resp.status_code == 200
        data = resp.json()
        assert data["suite_name"] == "API Test Prompt Suite"
        assert "metrics" in data
        assert data["metrics"]["detection_rate"] >= 50.0

    def test_list_reports_endpoint(self):
        resp = client.get("/agent/security/assessments/reports")
        assert resp.status_code == 200
        data = resp.json()
        assert "reports" in data
        assert isinstance(data["reports"], list)

    def test_get_report_endpoint(self):
        # Run a quick single scenario assessment first to get an ID
        payload = {"categories": ["approval_enforcement"], "suite_name": "Single Suite"}
        run_resp = client.post("/agent/security/assessments/run", json=payload)
        assert run_resp.status_code == 200
        rep_id = run_resp.json()["id"]

        resp = client.get(f"/agent/security/assessments/reports/{rep_id}")
        assert resp.status_code == 200
        data = resp.json()
        assert data["id"] == rep_id
        assert "findings" in data
        assert "results" in data

    def test_get_report_not_found(self):
        resp = client.get(f"/agent/security/assessments/reports/report-nonexistent-{uuid.uuid4().hex[:6]}")
        assert resp.status_code == 404

    def test_health_includes_assessment_fields(self):
        resp = client.get("/health")
        assert resp.status_code == 200
        data = resp.json()
        assert "security_assessment_active" in data
        assert "security_assessment_scenarios_count" in data
