"""Sensitive Data Detection models.

Defines enums, data classes, and result structures for detecting PII and credentials.
"""

from enum import Enum
from typing import List, Optional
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

class SensitiveDataResult(BaseModel):
    threat_detected: bool
    is_suspicious: bool
    matches: List[SensitiveDataMatch] = []
    overall_severity: Optional[DetectionSeverity] = None
    explanation: Optional[str] = None

class DetectionConfig(BaseModel):
    enabled: bool = True
    block_threshold: DetectionSeverity = DetectionSeverity.HIGH
    alert_threshold: DetectionSeverity = DetectionSeverity.MEDIUM
    # Future extensions: enable_ml, regex_toggles, etc.
