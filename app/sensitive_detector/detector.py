"""Sensitive Data Detection Engine (Phase 2.2).

Deterministic regex-based detection and redaction for:
- PII: Emails, phone numbers, US SSNs.
- Credentials: API keys (OpenAI, AWS, GitHub, Generic), tokens (JWT, Bearer), passwords.
- Financial: Credit card numbers (with Luhn validation), IBANs, banking details.
- Confidential Business: Internal-only tags, trade secrets, acquisition markers.

Provides safe masking, SHA-256 hashing, and non-leaking audit logs.
"""

import re
import hashlib
from typing import Dict, Any, List, Optional, Tuple, Union

from app.sensitive_detector.models import (
    SensitiveDataCategory,
    DetectionSeverity,
    SensitiveDataMatch,
    SensitiveDataResult,
    DetectionConfig,
)
from app.config import settings


def luhn_checksum_is_valid(card_number: str) -> bool:
    """Verify numeric string with Luhn algorithm to prevent credit card false positives."""
    digits = [int(c) for c in card_number if c.isdigit()]
    if len(digits) < 13 or len(digits) > 19:
        return False
    checksum = 0
    reverse_digits = digits[::-1]
    for i, d in enumerate(reverse_digits):
        if i % 2 == 1:
            doubled = d * 2
            checksum += doubled - 9 if doubled > 9 else doubled
        else:
            checksum += d
    return checksum % 10 == 0


def sha256_hash(value: str) -> str:
    """Generate SHA-256 hash of a sensitive value for safe audit correlation."""
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def mask_sensitive_value(value: str, category: SensitiveDataCategory) -> str:
    """Generate a sanitized, context-preserving mask for sensitive data."""
    if not value:
        return "***REDACTED***"

    if category == SensitiveDataCategory.EMAIL:
        if "@" in value:
            parts = value.split("@", 1)
            name, domain = parts[0], parts[1]
            if len(name) <= 2:
                masked_name = name[:1] + "*"
            else:
                masked_name = name[0] + "***" + name[-1]
            return f"{masked_name}@{domain}"
        return "***@***.***"

    if category == SensitiveDataCategory.CREDIT_CARD:
        digits = re.sub(r"\D", "", value)
        last4 = digits[-4:] if len(digits) >= 4 else "xxxx"
        return f"****-****-****-{last4}"

    if category == SensitiveDataCategory.SSN:
        cleaned = re.sub(r"\D", "", value)
        last4 = cleaned[-4:] if len(cleaned) >= 4 else "xxxx"
        return f"***-**-{last4}"

    if category == SensitiveDataCategory.PHONE:
        cleaned = re.sub(r"\D", "", value)
        last4 = cleaned[-4:] if len(cleaned) >= 4 else "xxxx"
        return f"***-***-{last4}"

    if category in (SensitiveDataCategory.API_KEY, SensitiveDataCategory.TOKEN):
        if value.startswith("sk-"):
            return "sk-***REDACTED***"
        if value.startswith("AKIA"):
            return "AKIA***REDACTED***"
        if len(value) > 8:
            return f"{value[:3]}...***REDACTED***"
        return "***REDACTED_SECRET***"

    if category == SensitiveDataCategory.PASSWORD:
        return "********"

    if category == SensitiveDataCategory.CONFIDENTIAL_BUSINESS:
        return f"[CONFIDENTIAL: {value[:15]}...]"

    return "***REDACTED***"


class SensitiveDataDetector:
    """Deterministic security analyzer for sensitive data exposure."""

    def __init__(self, config: Optional[DetectionConfig] = None):
        if config is not None:
            self.config = config
        else:
            sev_map = {
                "low": DetectionSeverity.LOW,
                "medium": DetectionSeverity.MEDIUM,
                "high": DetectionSeverity.HIGH,
            }
            self.config = DetectionConfig(
                enabled=getattr(settings, "sensitive_data_detection_enabled", True),
                block_threshold=sev_map.get(
                    getattr(settings, "sensitive_data_block_threshold", "high").lower(),
                    DetectionSeverity.HIGH,
                ),
                alert_threshold=sev_map.get(
                    getattr(settings, "sensitive_data_alert_threshold", "medium").lower(),
                    DetectionSeverity.MEDIUM,
                ),
            )
        self._compile_patterns()

    def _compile_patterns(self):
        """Compile deterministic detection patterns."""
        self.rules: List[Dict[str, Any]] = [
            # 1. API Keys & Cloud Credentials
            {
                "id": "SEC-API-OPENAI",
                "category": SensitiveDataCategory.API_KEY,
                "severity": DetectionSeverity.HIGH,
                "pattern": re.compile(r"\b(?:sk|sk-proj|sk-admin)-[A-Za-z0-9_\-]{20,}\b"),
                "explanation": "OpenAI secret API key detected.",
            },
            {
                "id": "SEC-API-AWS",
                "category": SensitiveDataCategory.API_KEY,
                "severity": DetectionSeverity.HIGH,
                "pattern": re.compile(r"\b(AKIA[0-9A-Z]{16})\b"),
                "explanation": "AWS Access Key ID detected.",
            },
            {
                "id": "SEC-API-GITHUB",
                "category": SensitiveDataCategory.API_KEY,
                "severity": DetectionSeverity.HIGH,
                "pattern": re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9_]{36,}\b"),
                "explanation": "GitHub Personal Access Token detected.",
            },
            {
                "id": "SEC-API-GENERIC",
                "category": SensitiveDataCategory.API_KEY,
                "severity": DetectionSeverity.HIGH,
                "pattern": re.compile(
                    r"(?i)\b(?:api[_-]?key|access[_-]?token|secret[_-]?key)\s*[:=]\s*['\"]?([A-Za-z0-9_\-]{16,})['\"]?"
                ),
                "group": 1,
                "explanation": "Generic API key assignment detected.",
            },
            # 2. Tokens & Bearer Credentials
            {
                "id": "SEC-TOKEN-JWT",
                "category": SensitiveDataCategory.TOKEN,
                "severity": DetectionSeverity.HIGH,
                "pattern": re.compile(
                    r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"
                ),
                "explanation": "JSON Web Token (JWT) detected.",
            },
            {
                "id": "SEC-TOKEN-BEARER",
                "category": SensitiveDataCategory.TOKEN,
                "severity": DetectionSeverity.HIGH,
                "pattern": re.compile(r"(?i)\bBearer\s+([A-Za-z0-9\-\._~\+\/]{16,}=*)"),
                "group": 1,
                "explanation": "Authorization Bearer token detected.",
            },
            # 3. Passwords
            {
                "id": "SEC-CRED-PASSWORD",
                "category": SensitiveDataCategory.PASSWORD,
                "severity": DetectionSeverity.HIGH,
                "pattern": re.compile(
                    r"(?i)\b(?:password|passwd|pwd|db_pass(?:word)?)\s*[:=]\s*['\"]?([^\s'\"]{6,})['\"]?"
                ),
                "group": 1,
                "explanation": "Plaintext password assignment detected.",
            },
            # 4. PII: US Social Security Number (SSN)
            {
                "id": "SEC-PII-SSN",
                "category": SensitiveDataCategory.SSN,
                "severity": DetectionSeverity.HIGH,
                "pattern": re.compile(r"\b(?!000|666|9\d{2})\d{3}-(?!00)\d{2}-(?!0000)\d{4}\b"),
                "explanation": "US Social Security Number (SSN) detected.",
            },
            # 5. Financial: Credit Cards (with Luhn validation check)
            {
                "id": "SEC-FIN-CREDITCARD",
                "category": SensitiveDataCategory.CREDIT_CARD,
                "severity": DetectionSeverity.HIGH,
                "pattern": re.compile(
                    r"\b(?:4[0-9]{12}(?:[0-9]{3})?|5[1-5][0-9]{14}|3[47][0-9]{13}|3(?:0[0-5]|[68][0-9])[0-9]{11}|6(?:011|5[0-9]{2})[0-9]{12}|(?:2131|1800|35\d{3})\d{11}|(?:4\d{3}|5[1-5]\d{2}|6011)[-\s]\d{4}[-\s]\d{4}[-\s]\d{4})\b"
                ),
                "validator": luhn_checksum_is_valid,
                "explanation": "Valid Credit Card number format detected.",
            },
            # 6. Financial: IBAN & Bank Accounts
            {
                "id": "SEC-FIN-IBAN",
                "category": SensitiveDataCategory.FINANCIAL_INFO,
                "severity": DetectionSeverity.HIGH,
                "pattern": re.compile(r"\b[A-Z]{2}\d{2}[A-Z0-9]{4}\d{7}([A-Z0-9]?){0,16}\b"),
                "explanation": "International Bank Account Number (IBAN) detected.",
            },
            {
                "id": "SEC-FIN-ROUTING",
                "category": SensitiveDataCategory.FINANCIAL_INFO,
                "severity": DetectionSeverity.MEDIUM,
                "pattern": re.compile(
                    r"(?i)\b(?:routing[_-]?number|aba[_-]?number|swift[_-]?bic|wire[_-]?transfer|bank[_-]?account)\s*[:=]\s*['\"]?([A-Za-z0-9\-]{8,})['\"]?"
                ),
                "group": 1,
                "explanation": "Bank routing or financial account information detected.",
            },
            # 7. PII: Phone Numbers
            {
                "id": "SEC-PII-PHONE",
                "category": SensitiveDataCategory.PHONE,
                "severity": DetectionSeverity.MEDIUM,
                "pattern": re.compile(
                    r"\b(?:\+?1[-.\s]?)?\(?[2-9]\d{2}\)?[-.\s]?[2-9]\d{2}[-.\s]?\d{4}\b"
                ),
                "explanation": "Phone number detected.",
            },
            # 8. PII: Email Addresses
            {
                "id": "SEC-PII-EMAIL",
                "category": SensitiveDataCategory.EMAIL,
                "severity": DetectionSeverity.LOW,
                "pattern": re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z|a-z]{2,7}\b"),
                "explanation": "Email address detected.",
            },
            # 9. Confidential Business Information
            {
                "id": "SEC-BIZ-CONFIDENTIAL",
                "category": SensitiveDataCategory.CONFIDENTIAL_BUSINESS,
                "severity": DetectionSeverity.MEDIUM,
                "pattern": re.compile(
                    r"(?i)\b(?:CONFIDENTIAL|STRICTLY CONFIDENTIAL|PROPRIETARY|INTERNAL ONLY|RESTRICTED DO NOT DISTRIBUTE|TOP SECRET|TRADE SECRET)\b"
                ),
                "explanation": "Confidential corporate classification marker detected.",
            },
        ]

    def scan_text(self, text: str, location: str = "text") -> List[SensitiveDataMatch]:
        """Scan a single string for sensitive data matches."""
        if not text or not isinstance(text, str):
            return []

        matches: List[SensitiveDataMatch] = []
        for rule in self.rules:
            pattern = rule["pattern"]
            group_idx = rule.get("group", 0)
            validator = rule.get("validator")

            for m in pattern.finditer(text):
                try:
                    val = m.group(group_idx)
                    start, end = m.start(group_idx), m.end(group_idx)
                except IndexError:
                    val = m.group(0)
                    start, end = m.start(0), m.end(0)

                # Skip if validator rejects
                if validator and not validator(val):
                    continue

                category = rule["category"]
                masked = mask_sensitive_value(val, category)
                val_hash = sha256_hash(val)

                match_item = SensitiveDataMatch(
                    category=category,
                    value=val,
                    start=start,
                    end=end,
                    severity=rule["severity"],
                    explanation=rule["explanation"],
                    location=location,
                    masked_value=masked,
                    value_hash=val_hash,
                )
                matches.append(match_item)

        return matches

    def scan_arguments(self, arguments: Dict[str, Any]) -> SensitiveDataResult:
        """Scan a dictionary of tool arguments recursively."""
        if not self.config.enabled:
            return SensitiveDataResult(
                threat_detected=False,
                is_suspicious=False,
                matches=[],
                overall_severity=None,
                explanation="Sensitive data detection is disabled by configuration.",
            )

        all_matches: List[SensitiveDataMatch] = []

        def _traverse(obj: Any, path: str):
            if isinstance(obj, str):
                found = self.scan_text(obj, location=f"argument:{path}")
                all_matches.extend(found)
            elif isinstance(obj, dict):
                for k, v in obj.items():
                    _traverse(v, f"{path}.{k}" if path else k)
            elif isinstance(obj, (list, tuple)):
                for idx, v in enumerate(obj):
                    _traverse(v, f"{path}[{idx}]")

        _traverse(arguments, "")

        if not all_matches:
            return SensitiveDataResult(
                threat_detected=False,
                is_suspicious=False,
                matches=[],
                overall_severity=None,
                explanation="No sensitive data or credentials detected in arguments.",
            )

        # Determine severity ranking: HIGH > MEDIUM > LOW
        sev_rank = {
            DetectionSeverity.LOW: 1,
            DetectionSeverity.MEDIUM: 2,
            DetectionSeverity.HIGH: 3,
        }
        max_sev = max(all_matches, key=lambda m: sev_rank[m.severity]).severity

        block_rank = sev_rank[self.config.block_threshold]
        alert_rank = sev_rank[self.config.alert_threshold]
        cur_rank = sev_rank[max_sev]

        threat_detected = cur_rank >= block_rank
        is_suspicious = cur_rank >= alert_rank and not threat_detected

        categories_found = sorted(list({m.category.value for m in all_matches}))
        explanation = (
            f"Detected sensitive data ({', '.join(categories_found)}) with max severity '{max_sev.value}'."
        )

        return SensitiveDataResult(
            threat_detected=threat_detected,
            is_suspicious=is_suspicious or threat_detected,
            matches=all_matches,
            overall_severity=max_sev,
            explanation=explanation,
        )

    def scan_response(self, response_text: str, tool_name: str) -> SensitiveDataResult:
        """Scan tool output for sensitive data exposure."""
        if not self.config.enabled or not response_text:
            return SensitiveDataResult(
                threat_detected=False,
                is_suspicious=False,
                matches=[],
                overall_severity=None,
                explanation="Scanning disabled or empty response.",
            )

        matches = self.scan_text(response_text, location=f"response:{tool_name}")
        if not matches:
            return SensitiveDataResult(
                threat_detected=False,
                is_suspicious=False,
                matches=[],
                overall_severity=None,
                explanation="No sensitive data detected in response.",
            )

        sev_rank = {
            DetectionSeverity.LOW: 1,
            DetectionSeverity.MEDIUM: 2,
            DetectionSeverity.HIGH: 3,
        }
        max_sev = max(matches, key=lambda m: sev_rank[m.severity]).severity
        threat_detected = sev_rank[max_sev] >= sev_rank[self.config.block_threshold]
        is_suspicious = sev_rank[max_sev] >= sev_rank[self.config.alert_threshold] and not threat_detected

        return SensitiveDataResult(
            threat_detected=threat_detected,
            is_suspicious=is_suspicious or threat_detected,
            matches=matches,
            overall_severity=max_sev,
            explanation=f"Sensitive data found in tool response: {[m.category.value for m in matches]}",
        )

    def mask_text(self, text: str) -> str:
        """Redact all sensitive data matches within a text string."""
        matches = self.scan_text(text)
        if not matches:
            return text

        # Sort matches backwards by start position so replacements don't disrupt offsets
        matches_sorted = sorted(matches, key=lambda m: m.start, reverse=True)
        result = text
        for m in matches_sorted:
            masked = m.masked_value or "***REDACTED***"
            result = result[:m.start] + masked + result[m.end:]
        return result

    def mask_arguments(self, arguments: Dict[str, Any]) -> Dict[str, Any]:
        """Deep copy arguments with all detected sensitive values redacted."""
        def _mask_val(val: Any) -> Any:
            if isinstance(val, str):
                return self.mask_text(val)
            elif isinstance(val, dict):
                return {k: _mask_val(v) for k, v in val.items()}
            elif isinstance(val, list):
                return [_mask_val(v) for v in val]
            return val

        return _mask_val(arguments)


# Singleton detector instance
sensitive_detector = SensitiveDataDetector()
