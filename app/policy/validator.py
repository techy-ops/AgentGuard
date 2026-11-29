"""Deterministic argument validation for AgentGuard tools.

Validates tool inputs against rules stored in the policy repository:
- path_safety: Prevents directory traversal attacks and restricts virtual paths.
- email_domain: Validates email syntax and blocks untrusted or malicious domains.
- not_empty: Enforces presence of required non-blank string inputs.
- max_length: Prevents buffer overflow and denial of service via oversized strings.
- range: Validates integer boundaries.
"""

import re
import logging
from typing import Dict, Any, List, Optional
from app.policy.models import ArgumentRule

logger = logging.getLogger("agentguard.validator")

EMAIL_REGEX = re.compile(r"^[a-zA-Z0-9_.+-]+@[a-zA-Z0-9-]+\.[a-zA-Z0-9-.]+$")


class ArgumentValidator:
    """Evaluates argument values against deterministic validation rules."""

    @staticmethod
    def validate_argument(arg_name: str, val: Any, rule: ArgumentRule) -> Optional[str]:
        """Validate an individual argument value.

        Returns:
            None if valid, or a violation string if validation fails.
        """
        cfg = rule.rule_config
        rule_type = rule.rule_type

        # 1. not_empty
        if rule_type == "not_empty":
            if val is None or (isinstance(val, str) and not val.strip()):
                return f"Argument '{arg_name}' must not be empty or blank."

        # 2. path_safety
        elif rule_type == "path_safety":
            if not isinstance(val, str):
                return f"Path argument '{arg_name}' must be a string."

            disallowed = cfg.get("disallowed_patterns", ["..", "../", "..\\"])
            for pat in disallowed:
                if pat in val:
                    return f"Security violation: path traversal pattern '{pat}' detected in '{arg_name}'."

            allowed_prefix = cfg.get("allowed_prefix")
            if allowed_prefix:
                normalized = "/" + val.lstrip("/").replace("\\", "/")
                if not normalized.startswith(allowed_prefix):
                    return (
                        f"Security violation: path '{val}' outside permitted boundary. "
                        f"Must reside within '{allowed_prefix}'."
                    )

        # 3. email_domain
        elif rule_type == "email_domain":
            if not isinstance(val, str):
                return f"Email argument '{arg_name}' must be a string."

            clean_email = val.strip()
            if not EMAIL_REGEX.match(clean_email):
                return f"Invalid email format: '{val}' is not a valid email address."

            disallowed_domains = cfg.get("disallowed_domains", [])
            domain = clean_email.split("@")[-1].lower()
            if domain in [d.lower() for d in disallowed_domains]:
                return f"Security violation: recipient domain '@{domain}' is blacklisted by policy."

        # 4. max_length
        elif rule_type == "max_length":
            max_len = cfg.get("max_length", 255)
            if isinstance(val, str) and len(val) > max_len:
                return f"Argument '{arg_name}' exceeds maximum allowed length of {max_len} characters (length: {len(val)})."

        # 5. range
        elif rule_type == "range":
            try:
                num = int(val)
                min_v = cfg.get("min")
                max_v = cfg.get("max")
                if min_v is not None and num < min_v:
                    return f"Argument '{arg_name}' must be at least {min_v}."
                if max_v is not None and num > max_v:
                    return f"Argument '{arg_name}' must be at most {max_v}."
            except (ValueError, TypeError):
                return f"Argument '{arg_name}' must be a numeric integer."

        return None

    @classmethod
    def validate_tool_arguments(
        cls,
        tool_name: str,
        arguments: Dict[str, Any],
        rules: List[ArgumentRule]
    ) -> Optional[str]:
        """Validate all arguments for a tool call against the provided rule set.

        Returns:
            First violation message encountered, or None if all arguments pass.
        """
        for rule in rules:
            arg_name = rule.argument_name
            # If the argument is present in arguments or required by rule
            val = arguments.get(arg_name)
            if val is None and rule.rule_type != "not_empty":
                continue

            violation = cls.validate_argument(arg_name, val, rule)
            if violation:
                logger.warning("Argument validation failed for tool '%s': %s", tool_name, violation)
                return violation

        return None
