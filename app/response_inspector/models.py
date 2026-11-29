"""Response Security Inspection models (Phase 2.3).

Defines enums, findings, results, and configuration for inspecting tool responses.
"""

from enum import Enum
from typing import List, Optional, Dict, Any
from pydantic import BaseModel, Field


class ResponseSecurityAction(str, Enum):
    ALLOW = "allow"
    FLAG = "flag"
    BLOCK = "block"
    SANITIZE = "sanitize"


class ThreatCategory(str, Enum):
    INDIRECT_INJECTION = "indirect_injection"
    HIDDEN_INSTRUCTION = "hidden_instruction"
    ROLE_MANIPULATION = "role_manipulation"
    SECURITY_BYPASS = "security_bypass"
    MALICIOUS_URL = "malicious_url"
    SENSITIVE_DATA_EXPOSURE = "sensitive_data_exposure"
    SYSTEM_PROMPT_SPOOFING = "system_prompt_spoofing"
    SUSPICIOUS_PAYLOAD = "suspicious_payload"


class InspectionSeverity(str, Enum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class ResponseThreatFinding(BaseModel):
    category: ThreatCategory
    severity: InspectionSeverity
    explanation: str
    pattern_id: Optional[str] = None
    matched_span: Optional[str] = None
    location: Optional[str] = "response"

    def safe_dict(self) -> Dict[str, Any]:
        """Return dict representation safe for logging and client responses."""
        d = self.model_dump()
        if d.get("matched_span") and len(d["matched_span"]) > 80:
            d["matched_span"] = d["matched_span"][:77] + "..."
        return d


class ResponseInspectionResult(BaseModel):
    action: ResponseSecurityAction
    is_threat: bool = False
    is_suspicious: bool = False
    overall_severity: InspectionSeverity = InspectionSeverity.LOW
    findings: List[ResponseThreatFinding] = []
    original_hash: str
    sanitized_content: Optional[str] = None
    explanation: str

    def safe_dict(self) -> Dict[str, Any]:
        """Return non-leaking dictionary for logging and reporting."""
        return {
            "action": self.action.value,
            "is_threat": self.is_threat,
            "is_suspicious": self.is_suspicious,
            "overall_severity": self.overall_severity.value,
            "findings": [f.safe_dict() for f in self.findings],
            "original_hash": self.original_hash,
            "explanation": self.explanation,
            "has_sanitized_content": self.sanitized_content is not None,
        }


class ResponseInspectionConfig(BaseModel):
    enabled: bool = True
    default_action: ResponseSecurityAction = ResponseSecurityAction.SANITIZE
    block_threshold: InspectionSeverity = InspectionSeverity.HIGH
    flag_threshold: InspectionSeverity = InspectionSeverity.MEDIUM
