"""Telemetry payload & attribute sanitization helpers (Phase 4.3).

Ensures OpenTelemetry spans, metrics, and exported traces never expose raw secrets,
credentials, tokens, or sensitive payloads by default.
"""

from typing import Any, Dict, List, Optional
from app.sensitive_detector.detector import sensitive_detector

SENSITIVE_ATTRIBUTE_KEYS = frozenset({
    "password",
    "passwd",
    "secret",
    "api_key",
    "apikey",
    "token",
    "auth",
    "authorization",
    "credential",
    "private_key",
    "ssn",
    "credit_card",
    "card_number",
    "one_time_auth_token",
    "x-api-key",
    "prompt",
    "user_prompt",
    "body",
    "raw_result",
    "raw_output",
    "arguments",
    "arguments_json",
})


def sanitize_text(value: Optional[str], max_len: int = 180) -> Optional[str]:
    """Mask sensitive tokens/PII and bound text length for telemetry safety."""
    if value is None:
        return None
    text = str(value)
    if not text:
        return text
    try:
        masked = sensitive_detector.mask_text(text)
    except Exception:
        masked = "[MASK_ERROR]"
    if len(masked) > max_len:
        return masked[: max_len - 3] + "..."
    return masked


def safe_arg_keys(arguments: Optional[Dict[str, Any]]) -> List[str]:
    """Return sorted argument key names without exposing argument values."""
    if not isinstance(arguments, dict):
        return []
    return sorted(str(k) for k in arguments.keys())


def sanitize_attributes(attributes: Optional[Dict[str, Any]]) -> Dict[str, Any]:
    """Sanitize span/metric attribute dict to prevent secret leakage."""
    if not attributes:
        return {}
    clean: Dict[str, Any] = {}
    for raw_key, raw_val in attributes.items():
        if raw_val is None:
            continue
        key = str(raw_key)
        lower_key = key.lower()
        if any(marker in lower_key for marker in SENSITIVE_ATTRIBUTE_KEYS):
            clean[key] = "[REDACTED]"
            continue

        if isinstance(raw_val, bool):
            clean[key] = raw_val
        elif isinstance(raw_val, (int, float)):
            clean[key] = raw_val
        elif isinstance(raw_val, str):
            clean[key] = sanitize_text(raw_val)
        elif isinstance(raw_val, (list, tuple)):
            clean[key] = [sanitize_text(str(item), max_len=80) for item in list(raw_val)[:20]]
        else:
            clean[key] = sanitize_text(str(raw_val))
    return clean
