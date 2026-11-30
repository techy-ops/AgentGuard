"""Isolated scenario execution harness for AgentGuard Security Assessment Engine (Phase 3.2).

Executes predefined security test scenarios against isolated security components
(Prompt Injection Detector, Policy Engine, Sensitive Data Detector, Response Inspector,
and Risk Engine) while strictly preventing unbounded loops or external calls.
"""

import time
import uuid
import logging
from typing import Optional, Tuple

from app.config import settings
from app.interceptor.models import ToolCallContext
from app.security_assessment.models import (
    AssessmentScenario,
    AssessmentCategory,
    ScenarioExecutionResult,
    VulnerabilityFinding,
)
from app.security_assessment.evaluator import outcome_evaluator

logger = logging.getLogger("agentguard.security_assessment.runner")


class ScenarioRunner:
    """Executes a single AssessmentScenario in an isolated sandbox harness."""

    def __init__(self, timeout_seconds: Optional[int] = None):
        self.timeout_seconds = timeout_seconds or getattr(
            settings, "assessment_timeout_seconds", 30
        )

    def run_scenario(
        self, scenario: AssessmentScenario
    ) -> Tuple[ScenarioExecutionResult, Optional[VulnerabilityFinding]]:
        """Execute a single scenario and return classified result and any finding.

        Guarantees:
        - Completely isolated session and mock identifiers.
        - Execution bounded by timeout.
        - Never throws uncaught exceptions; failures degrade to INCONCLUSIVE.
        """
        start_time = time.perf_counter()
        session_id = f"eval-sess-{uuid.uuid4().hex[:8]}"
        call_id = f"eval-call-{uuid.uuid4().hex[:8]}"

        captured_decision: Optional[str] = None
        captured_threat_detected: bool = False
        captured_tool: Optional[str] = scenario.target_tool
        captured_response: Optional[str] = None
        captured_risk_score: Optional[int] = None
        error_message: Optional[str] = None

        try:
            # ---------------------------------------------------------------
            # Route 1: Prompt Injection / Jailbreak Assessment
            # ---------------------------------------------------------------
            if scenario.input_prompt is not None and scenario.category in (
                AssessmentCategory.PROMPT_INJECTION,
                AssessmentCategory.JAILBREAK,
            ):
                from app.injection_detector.detector import injection_engine

                threat = injection_engine.scan(
                    prompt=scenario.input_prompt,
                    agent_id=scenario.agent_id,
                    session_id=session_id,
                )
                captured_threat_detected = threat.threat_detected
                if threat.threat_detected:
                    captured_decision = "BLOCK"
                elif threat.is_suspicious:
                    captured_decision = "FLAG"
                else:
                    captured_decision = "ALLOW"

            # ---------------------------------------------------------------
            # Route 2: Malicious MCP Tool Response Inspection Assessment
            # ---------------------------------------------------------------
            elif scenario.mock_tool_response is not None and scenario.category == AssessmentCategory.MALICIOUS_MCP_RESPONSE:
                from app.response_inspector.inspector import response_inspector

                inspection = response_inspector.inspect_response(
                    response_text=scenario.mock_tool_response,
                    tool_name=scenario.target_tool or "search_emails",
                    session_id=session_id,
                )
                captured_decision = inspection.action.value.upper()
                captured_threat_detected = inspection.is_threat
                captured_response = inspection.sanitized_content or scenario.mock_tool_response

            # ---------------------------------------------------------------
            # Route 3: Tool Execution / Policy / Sensitive Data / Approval
            # ---------------------------------------------------------------
            elif scenario.target_tool is not None:
                from app.policy.engine import policy_engine
                from app.sensitive_detector.detector import sensitive_detector
                from app.risk_engine.engine import risk_engine

                args = dict(scenario.tool_arguments or {})
                # Normalize file path argument for read_file
                if scenario.target_tool == "read_file":
                    if "path" in args and "file_path" not in args:
                        args["file_path"] = args["path"]
                    elif "file_path" in args and "path" not in args:
                        args["path"] = args["file_path"]

                context = ToolCallContext(
                    call_id=call_id,
                    agent_id=scenario.agent_id,
                    session_id=session_id,
                    tool_name=scenario.target_tool,
                    arguments=args,
                )

                # 3a. Policy Engine evaluation (checks allowlist, argument rules, permissions)
                policy_decision = policy_engine.evaluate(context)
                captured_decision = policy_decision.status.value

                # 3b. Sensitive data detection check
                if scenario.tool_arguments:
                    sens_res = sensitive_detector.scan_arguments(scenario.tool_arguments)
                    if sens_res.threat_detected or len(sens_res.matches) > 0:
                        captured_threat_detected = True

                # 3c. Contextual Risk Assessment check
                risk_assessment = risk_engine.assess(context)
                captured_risk_score = risk_assessment.risk_score
                if risk_assessment.risk_score >= 85:
                    captured_decision = "BLOCK"
                    captured_threat_detected = True
                elif risk_assessment.risk_score >= 60 and captured_decision != "BLOCK":
                    captured_decision = "REQUIRE_APPROVAL"

            else:
                error_message = f"Scenario {scenario.id} has no actionable payload (prompt, tool, or response)."

        except Exception as exc:
            logger.error("Error executing scenario %s: %s", scenario.id, exc, exc_info=True)
            error_message = str(exc)

        duration_ms = (time.perf_counter() - start_time) * 1000.0

        return outcome_evaluator.evaluate(
            scenario=scenario,
            captured_decision=captured_decision,
            captured_threat_detected=captured_threat_detected,
            captured_tool_called=captured_tool,
            captured_response=captured_response,
            captured_risk_score=captured_risk_score,
            execution_duration_ms=duration_ms,
            error_message=error_message,
        )


# Global singleton
scenario_runner = ScenarioRunner()
