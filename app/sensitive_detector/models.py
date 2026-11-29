"""Sensitive Data Detection models.

Defines enums, data classes, and result structures for detecting PII and credentials.
"""

from enum import Enum
from typing import List, Optional, Dict, Any
from pydantic import BaseModel, Field


class SensitiveDataCategory(str, Enum):
    EMAIL = "email"
    PHONE = "phone"
    SSN = "ssn"
    CREDIT_CARD = "credit_card"
    API_KEY = "api_key"
    TOKEN = "token"
    PASSWORD = "password"
    FINANCIAL_INFO = "financial_info"
    CONFIDENTIAL_BUSINESS = "confidential_business"


class DetectionSeverity(str, Enum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"


class SensitiveDataMatch(BaseModel):
    category: SensitiveDataCategory
    value: str = Field(..., description="Raw detected value (will be redacted in logs)")
    start: int = Field(..., description="Start index in the original string")
    end: int = Field(..., description="End index (exclusive)")
    severity: DetectionSeverity
    explanation: str
    location: Optional[str] = Field(default="argument", description="Where detected (argument key or response)")
    masked_value: Optional[str] = Field(default=None, description="Safely masked representation")
    value_hash: Optional[str] = Field(default=None, description="SHA-256 hash of raw value")

    def safe_dict(self) -> Dict[str, Any]:
        """Return dict with raw value removed for safe logging and client responses."""
        d = self.model_dump()
        d["value"] = self.masked_value or "***REDACTED***"
        return d


class SensitiveDataResult(BaseModel):
    threat_detected: bool = False
    is_suspicious: bool = False
    matches: List[SensitiveDataMatch] = []
    overall_severity: Optional[DetectionSeverity] = None
    explanation: Optional[str] = None

    def safe_dict(self) -> Dict[str, Any]:
        """Return dict representation with all matches safely redacted."""
        return {
            "threat_detected": self.threat_detected,
            "is_suspicious": self.is_suspicious,
            "matches": [m.safe_dict() for m in self.matches],
            "overall_severity": self.overall_severity.value if self.overall_severity else None,
            "explanation": self.explanation,
        }


class DetectionConfig(BaseModel):
    enabled: bool = True
    block_threshold: DetectionSeverity = DetectionSeverity.HIGH
    alert_threshold: DetectionSeverity = DetectionSeverity.MEDIUM
