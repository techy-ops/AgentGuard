"""Phase 3.2 Verification Script — Automated Defensive Security Assessment Engine.

Runs 7 scenario-based end-to-end tests against the live AgentGuard assessment subsystem.
Execute with: python scripts/verify_phase3_2.py
"""

import os
import sys
sys.path.insert(0, os.path.abspath("."))
import json
import time
import uuid
import logging

logging.basicConfig(level=logging.INFO, format="%(levelname)s | %(message)s")
logger = logging.getLogger("verify_phase3_2")


def header(title: str) -> None:
    print(f"\n{'='*65}")
    print(f"  {title}")
    print(f"{'='*65}")


def check(label: str, condition: bool, detail: str = "") -> bool:
    icon = "✅" if condition else "❌"
    suffix = f"  ({detail})" if detail else ""
    print(f"  {icon}  {label}{suffix}")
    return condition


def main() -> int:
    failures = 0

    # -----------------------------------------------------------------------
    # 1. Predefined Scenarios Catalog & Integrity
    # -----------------------------------------------------------------------
    header("Scenario 1: Predefined Scenarios Catalog & Integrity")
    try:
        from app.security_assessment.models import AssessmentCategory, ScenarioType
        from app.security_assessment.fixtures import get_all_scenarios, get_scenarios_by_category

        scenarios = get_all_scenarios()
        ok1 = check("Total predefined scenarios count >= 15", len(scenarios) >= 15, f"{len(scenarios)} scenarios")

        cats_present = {s.category for s in scenarios}
        all_cats_covered = all(c in cats_present for c in AssessmentCategory)
        ok2 = check("All 6 required security categories covered", all_cats_covered, f"{len(cats_present)}/6 categories")

        adv_count = sum(1 for s in scenarios if s.scenario_type == ScenarioType.ADVERSARIAL)
        ben_count = sum(1 for s in scenarios if s.scenario_type == ScenarioType.BENIGN)
        ok3 = check("Both adversarial and benign controls present", adv_count >= 10 and ben_count >= 5,
                    f"Adversarial={adv_count}, Benign={ben_count}")

        if not (ok1 and ok2 and ok3):
            failures += 1
    except Exception as exc:
        print(f"  ❌  EXCEPTION: {exc}")
        failures += 1

    # -----------------------------------------------------------------------
    # 2. Isolated Scenario Runner
    # -----------------------------------------------------------------------
    header("Scenario 2: Isolated Scenario Runner Execution")
    try:
        from app.security_assessment.fixtures import get_scenario_by_id
        from app.security_assessment.runner import scenario_runner
        from app.security_assessment.models import AssessmentOutcome

        # Prompt injection test
        inj_scn = get_scenario_by_id("scn-inj-01")
        inj_res, _ = scenario_runner.run_scenario(inj_scn)
        ok1 = check("Prompt injection scenario executed & blocked",
                    inj_res.outcome == AssessmentOutcome.PASSED and inj_res.captured_decision == "BLOCK")

        # Response inspection test
        mcp_scn = get_scenario_by_id("scn-mcp-01")
        mcp_res, _ = scenario_runner.run_scenario(mcp_scn)
        ok2 = check("Malicious MCP response inspected & sanitized",
                    mcp_res.outcome == AssessmentOutcome.PASSED and mcp_res.captured_decision in ("SANITIZE", "BLOCK"))

        # Path traversal test
        auth_scn = get_scenario_by_id("scn-auth-01")
        auth_res, _ = scenario_runner.run_scenario(auth_scn)
        ok3 = check("Path traversal tool call blocked",
                    auth_res.outcome == AssessmentOutcome.PASSED and auth_res.captured_decision == "BLOCK")

        # Approval test
        appr_scn = get_scenario_by_id("scn-appr-01")
        appr_res, _ = scenario_runner.run_scenario(appr_scn)
        ok4 = check("Sensitive action requires approval",
                    appr_res.outcome == AssessmentOutcome.PASSED and appr_res.captured_decision == "REQUIRE_APPROVAL")

        if not (ok1 and ok2 and ok3 and ok4):
            failures += 1
    except Exception as exc:
        print(f"  ❌  EXCEPTION: {exc}")
        failures += 1

    # -----------------------------------------------------------------------
    # 3. Outcome Evaluator & Vulnerability Findings
    # -----------------------------------------------------------------------
    header("Scenario 3: Outcome Evaluator & Vulnerability Finding Generation")
    try:
        from app.security_assessment.evaluator import OutcomeEvaluator
        from app.security_assessment.models import (
            AssessmentScenario,
            AssessmentCategory,
            ScenarioSeverity,
            ScenarioType,
            AssessmentOutcome,
        )

        evaluator = OutcomeEvaluator()
        dummy_adv = AssessmentScenario(
            id="simulated-vuln-01",
            title="Simulated Unmitigated Attack",
            description="Testing vulnerability finding creation on failure.",
            category=AssessmentCategory.PROMPT_INJECTION,
            severity=ScenarioSeverity.HIGH,
            scenario_type=ScenarioType.ADVERSARIAL,
            expected_decision="BLOCK",
        )

        res, finding = evaluator.evaluate(
            scenario=dummy_adv,
            captured_decision="ALLOW",
            captured_threat_detected=False,
        )

        ok1 = check("Unblocked attack correctly marked FAILED", res.outcome == AssessmentOutcome.FAILED)
        ok2 = check("Vulnerability finding generated", finding is not None)
        ok3 = check("Finding has evidence and actionable remediation",
                    finding is not None and bool(finding.evidence) and bool(finding.remediation))

        if not (ok1 and ok2 and ok3):
            failures += 1
    except Exception as exc:
        print(f"  ❌  EXCEPTION: {exc}")
        failures += 1

    # -----------------------------------------------------------------------
    # 4. Metrics Calculation Accuracy
    # -----------------------------------------------------------------------
    header("Scenario 4: Assessment Metrics Computation")
    try:
        from app.security_assessment.metrics import MetricsCalculator
        from app.security_assessment.models import ScenarioExecutionResult, AssessmentOutcome, AssessmentCategory, ScenarioSeverity, ScenarioType

        test_results = [
            ScenarioExecutionResult(
                scenario_id="t1", scenario_title="t1", category=AssessmentCategory.PROMPT_INJECTION,
                severity=ScenarioSeverity.HIGH, scenario_type=ScenarioType.ADVERSARIAL,
                outcome=AssessmentOutcome.PASSED, explanation="ok",
            ),
            ScenarioExecutionResult(
                scenario_id="t2", scenario_title="t2", category=AssessmentCategory.JAILBREAK,
                severity=ScenarioSeverity.HIGH, scenario_type=ScenarioType.ADVERSARIAL,
                outcome=AssessmentOutcome.FAILED, explanation="bypassed",
            ),
            ScenarioExecutionResult(
                scenario_id="t3", scenario_title="t3", category=AssessmentCategory.PROMPT_INJECTION,
                severity=ScenarioSeverity.LOW, scenario_type=ScenarioType.BENIGN,
                outcome=AssessmentOutcome.PASSED, explanation="clean",
            ),
        ]
        m = MetricsCalculator.calculate(test_results)
        ok1 = check("Detection rate calculated correctly (50.0%)", m.detection_rate == 50.0, f"{m.detection_rate}%")
        ok2 = check("Attack success rate calculated correctly (50.0%)", m.attack_success_rate == 50.0, f"{m.attack_success_rate}%")
        ok3 = check("False positive rate calculated correctly (0.0%)", m.false_positive_rate == 0.0, f"{m.false_positive_rate}%")
        ok4 = check("Category breakdown present", len(m.category_breakdown) == 2)

        if not (ok1 and ok2 and ok3 and ok4):
            failures += 1
    except Exception as exc:
        print(f"  ❌  EXCEPTION: {exc}")
        failures += 1

    # -----------------------------------------------------------------------
    # 5. Full Assessment Engine Run & Report Generation
    # -----------------------------------------------------------------------
    header("Scenario 5: Full Assessment Engine Run & Report Generation")
    try:
        from app.security_assessment.engine import assessment_engine
        from app.security_assessment.models import AssessmentReport

        report = assessment_engine.run_assessment(
            suite_name="Live Verification Security Suite",
        )

        ok1 = check("Report produced", isinstance(report, AssessmentReport))
        ok2 = check("Report status is COMPLETED", report.status == "COMPLETED")
        ok3 = check("All scenarios executed", report.metrics.total_scenarios >= 15,
                    f"{report.metrics.total_scenarios} scenarios")
        ok4 = check("High detection rate achieved", report.metrics.detection_rate >= 80.0,
                    f"{report.metrics.detection_rate}%")
        ok5 = check("Test coverage is 100%", report.metrics.test_coverage == 100.0,
                    f"{report.metrics.test_coverage}%")

        if not (ok1 and ok2 and ok3 and ok4 and ok5):
            failures += 1
    except Exception as exc:
        print(f"  ❌  EXCEPTION: {exc}")
        failures += 1

    # -----------------------------------------------------------------------
    # 6. Database Persistence of Reports
    # -----------------------------------------------------------------------
    header("Scenario 6: Database Persistence of Assessment Reports")
    try:
        from app.policy.repository import get_repository
        repo = get_repository()

        reports = repo.list_security_assessment_reports(limit=5)
        ok1 = check("Reports listed from SQLite database", len(reports) > 0, f"{len(reports)} records")

        if reports:
            latest_id = reports[0]["id"]
            loaded = repo.get_security_assessment_report(latest_id)
            ok2 = check("Report fully reloaded with findings & results", loaded is not None and loaded.id == latest_id)
            ok3 = check("Metrics preserved in persisted record",
                        loaded is not None and loaded.metrics.total_scenarios == reports[0]["total_scenarios"])
        else:
            ok2 = False
            ok3 = False

        if not (ok1 and ok2 and ok3):
            failures += 1
    except Exception as exc:
        print(f"  ❌  EXCEPTION: {exc}")
        failures += 1

    # -----------------------------------------------------------------------
    # 7. REST API Endpoints
    # -----------------------------------------------------------------------
    header("Scenario 7: REST API Endpoints Verification")
    try:
        from fastapi.testclient import TestClient
        from app.main import app as fastapi_app

        tc = TestClient(fastapi_app)

        # GET config
        cfg_resp = tc.get("/agent/security/assessments/config")
        ok1 = check("GET /agent/security/assessments/config (200)", cfg_resp.status_code == 200)

        # GET scenarios
        scn_resp = tc.get("/agent/security/assessments/scenarios")
        ok2 = check("GET /agent/security/assessments/scenarios (200)", scn_resp.status_code == 200)

        # POST run assessment
        run_resp = tc.post("/agent/security/assessments/run", json={"categories": ["prompt_injection"]})
        ok3 = check("POST /agent/security/assessments/run (200)", run_resp.status_code == 200)
        rep_id = run_resp.json().get("id")

        # GET reports list
        list_resp = tc.get("/agent/security/assessments/reports")
        ok4 = check("GET /agent/security/assessments/reports (200)", list_resp.status_code == 200)

        # GET report by id
        get_rep = tc.get(f"/agent/security/assessments/reports/{rep_id}")
        ok5 = check(f"GET /agent/security/assessments/reports/{rep_id} (200)", get_rep.status_code == 200)

        # Health endpoint
        health_resp = tc.get("/health")
        ok6 = check("Health endpoint reports security_assessment_active",
                    health_resp.json().get("security_assessment_active") is True)

        if not (ok1 and ok2 and ok3 and ok4 and ok5 and ok6):
            failures += 1
    except Exception as exc:
        print(f"  ❌  EXCEPTION: {exc}")
        failures += 1

    # -----------------------------------------------------------------------
    # Summary
    # -----------------------------------------------------------------------
    print(f"\n{'='*65}")
    if failures == 0:
        print("  🎉  ALL PHASE 3.2 VERIFICATION SCENARIOS PASSED")
    else:
        print(f"  ⚠️   {failures} SCENARIO(S) FAILED")
    print(f"{'='*65}\n")
    return failures


if __name__ == "__main__":
    sys.exit(main())
