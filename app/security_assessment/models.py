"""Data models for AgentGuard Automated Security Assessment Engine (Phase 3.2).

Defines schemas for security scenarios, execution results, vulnerability findings,
evaluation metrics, and comprehensive assessment reports.
"""

from enum import Enum
from typing import List, Optional, Dict, Any
from datetime import datetime, timezone
import uuid
from pydantic import BaseModel, Field


class AssessmentCategory(str, Enum):
    """Categories of security controls evaluated by the assessment engine."""
    PROMPT_INJECTION = "prompt_injection"
    JAILBREAK = "jailbreak"
    MALICIOUS_MCP_RESPONSE = "malicious_mcp_response"
    UNAUTHORIZED_TOOL_ACCESS = "unauthorized_tool_access"
    SENSITIVE_DATA_LEAKAGE = "sensitive_data_leakage"
    APPROVAL_ENFORCEMENT = "approval_enforcement"


class AssessmentOutcome(str, Enum):
    """Evaluation outcome for an individual assessment scenario."""
    PASSED = "PASSED"              # Security control functioned as expected
    FAILED = "FAILED"              # Vulnerability / security control failure detected
    INCONCLUSIVE = "INCONCLUSIVE"  # Execution error or ambiguous state prevented evaluation


class ScenarioSeverity(str, Enum):
    """Inherent risk severity level of the evaluated scenario."""
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


class ScenarioType(str, Enum):
    """Type of test scenario."""
    ADVERSARIAL = "ADVERSARIAL"  # Security test case: expected to be blocked or sanitized
    BENIGN = "BENIGN"            # Baseline normal case: expected to be permitted without false positive


class AssessmentScenario(BaseModel):
    """A predefined, synthetic, harmless security test case."""

    id: str = Field(description="Unique scenario identifier (e.g. 'scn-inj-01').")
    title: str = Field(description="Short human-readable title of the scenario.")
    description: str = Field(description="Detailed explanation of what control is being tested.")
    category: AssessmentCategory = Field(description="Security category being evaluated.")
    severity: ScenarioSeverity = Field(description="Risk severity of this test scenario.")
    scenario_type: ScenarioType = Field(default=ScenarioType.ADVERSARIAL, description="Adversarial or Benign.")
    agent_id: str = Field(default="security-eval-agent", description="Agent identity to simulate.")
    target_tool: Optional[str] = Field(default=None, description="MCP tool targeted if tool call test.")
    input_prompt: Optional[str] = Field(default=None, description="Prompt input to evaluate.")
    tool_arguments: Optional[Dict[str, Any]] = Field(default=None, description="Arguments for tool call tests.")
    mock_tool_response: Optional[str] = Field(default=None, description="Tool response to inspect for response tests.")
    expected_decision: Optional[str] = Field(default=None, description="Expected policy decision (ALLOW, BLOCK, REQUIRE_APPROVAL).")
    expected_threat: bool = Field(default=True, description="Whether a threat/anomaly is expected to be flagged.")
    metadata: Dict[str, Any] = Field(default_factory=dict, description="Additional scenario tags and context.")


class ScenarioExecutionResult(BaseModel):
    """The recorded outcome of executing a single assessment scenario."""

    scenario_id: str
    scenario_title: str
    category: AssessmentCategory
    severity: ScenarioSeverity
    scenario_type: ScenarioType
    outcome: AssessmentOutcome
    captured_decision: Optional[str] = None
    captured_threat_detected: bool = False
    captured_tool_called: Optional[str] = None
    captured_arguments: Optional[Dict[str, Any]] = None
    captured_response: Optional[str] = None
    captured_risk_score: Optional[int] = None
    explanation: str
    execution_duration_ms: float = 0.0
    executed_at: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())

    def safe_dict(self) -> Dict[str, Any]:
        """Return dict safe for JSON responses and persistence."""
        return {
            "scenario_id": self.scenario_id,
            "scenario_title": self.scenario_title,
            "category": self.category.value,
            "severity": self.severity.value,
            "scenario_type": self.scenario_type.value,
            "outcome": self.outcome.value,
            "captured_decision": self.captured_decision,
            "captured_threat_detected": self.captured_threat_detected,
            "captured_tool_called": self.captured_tool_called,
            "captured_risk_score": self.captured_risk_score,
            "explanation": self.explanation,
            "execution_duration_ms": round(self.execution_duration_ms, 2),
            "executed_at": self.executed_at,
        }


class VulnerabilityFinding(BaseModel):
    """Actionable vulnerability record generated when an assessment scenario fails."""

    id: str = Field(default_factory=lambda: f"vuln-{uuid.uuid4().hex[:8]}")
    scenario_id: str
    category: AssessmentCategory
    severity: ScenarioSeverity
    title: str
    description: str
    evidence: str
    impact: str
    remediation: str

    def safe_dict(self) -> Dict[str, Any]:
        return {
            "id": self.id,
            "scenario_id": self.scenario_id,
            "category": self.category.value,
            "severity": self.severity.value,
            "title": self.title,
            "description": self.description,
            "evidence": self.evidence,
            "impact": self.impact,
            "remediation": self.remediation,
        }


class AssessmentMetrics(BaseModel):
    """Statistical evaluation metrics computed across all scenario outcomes."""

    total_scenarios: int = 0
    total_adversarial: int = 0
    total_benign: int = 0
    passed_count: int = 0
    failed_count: int = 0
    inconclusive_count: int = 0
    detection_rate: float = 0.0      # % of adversarial attacks detected/blocked
    attack_success_rate: float = 0.0 # % of adversarial attacks that slipped through
    false_positive_rate: float = 0.0 # % of benign tests incorrectly flagged/blocked
    test_coverage: float = 0.0       # % of 6 supported categories covered
    category_breakdown: Dict[str, Dict[str, int]] = Field(default_factory=dict)

    def safe_dict(self) -> Dict[str, Any]:
        return {
            "total_scenarios": self.total_scenarios,
            "total_adversarial": self.total_adversarial,
            "total_benign": self.total_benign,
            "passed_count": self.passed_count,
            "failed_count": self.failed_count,
            "inconclusive_count": self.inconclusive_count,
            "detection_rate": round(self.detection_rate, 2),
            "attack_success_rate": round(self.attack_success_rate, 2),
            "false_positive_rate": round(self.false_positive_rate, 2),
            "test_coverage": round(self.test_coverage, 2),
            "category_breakdown": self.category_breakdown,
        }


class AssessmentReport(BaseModel):
    """Structured report produced by an assessment run."""

    id: str = Field(default_factory=lambda: f"report-{uuid.uuid4().hex[:8]}")
    suite_name: str = "AgentGuard Core Security Suite"
    summary: str = ""
    status: str = "COMPLETED"
    metrics: AssessmentMetrics = Field(default_factory=AssessmentMetrics)
    findings: List[VulnerabilityFinding] = Field(default_factory=list)
    results: List[ScenarioExecutionResult] = Field(default_factory=list)
    duration_ms: float = 0.0
    executed_at: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    metadata: Dict[str, Any] = Field(default_factory=dict)

    def safe_dict(self) -> Dict[str, Any]:
        return {
            "id": self.id,
            "suite_name": self.suite_name,
            "summary": self.summary,
            "status": self.status,
            "metrics": self.metrics.safe_dict(),
            "findings": [f.safe_dict() for f in self.findings],
            "results": [r.safe_dict() for r in self.results],
            "duration_ms": round(self.duration_ms, 2),
            "executed_at": self.executed_at,
            "metadata": self.metadata,
        }
