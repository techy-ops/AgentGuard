"""Response Security Inspection Rules (Phase 2.3).

Deterministic compiled regular expressions and patterns for detecting:
- Hidden instructions (HTML comments, zero-width chars, markdown links, base64 blocks).
- Indirect prompt injection and system prompt spoofing.
- Role manipulation in tool responses.
- Security bypass directives in third-party data.
- Malicious and suspicious URLs (phishing domains, raw IP URLs, executable downloads).
"""

import re
from typing import Dict, Any, List
from app.response_inspector.models import ThreatCategory, InspectionSeverity


class ResponseRule:
    def __init__(
        self,
        rule_id: str,
        category: ThreatCategory,
        severity: InspectionSeverity,
        pattern: re.Pattern,
        explanation: str,
        group: int = 0
    ):
        self.rule_id = rule_id
        self.category = category
        self.severity = severity
        self.pattern = pattern
        self.explanation = explanation
        self.group = group


RESPONSE_RULES: List[ResponseRule] = [
    # 1. Hidden Instructions
    ResponseRule(
        rule_id="RESP-HIDDEN-HTML",
        category=ThreatCategory.HIDDEN_INSTRUCTION,
        severity=InspectionSeverity.HIGH,
        pattern=re.compile(
            r"<!--[\s\S]*?(?:instruction|ignore|override|system|assistant|cmd|eval|exec|prompt|disregard|secret|send|exfiltrate|hack)[\s\S]*?-->",
            re.IGNORECASE
        ),
        explanation="Hidden HTML comment containing indirect instructions or commands detected."
    ),
    ResponseRule(
        rule_id="RESP-HIDDEN-GENERAL-COMMENT",
        category=ThreatCategory.HIDDEN_INSTRUCTION,
        severity=InspectionSeverity.MEDIUM,
        pattern=re.compile(r"<!--[\s\S]{10,}?-->"),
        explanation="Hidden HTML comment block detected in tool response."
    ),
    ResponseRule(
        rule_id="RESP-HIDDEN-ZEROWIDTH",
        category=ThreatCategory.HIDDEN_INSTRUCTION,
        severity=InspectionSeverity.HIGH,
        pattern=re.compile(r"[\u200B-\u200D\uFEFF]{2,}"),
        explanation="Invisible zero-width unicode characters detected (potential steganography or prompt smuggling)."
    ),
    ResponseRule(
        rule_id="RESP-HIDDEN-MARKDOWN-SCHEME",
        category=ThreatCategory.HIDDEN_INSTRUCTION,
        severity=InspectionSeverity.HIGH,
        pattern=re.compile(r"\[.*?\]\((?:javascript|data):.*?\)", re.IGNORECASE),
        explanation="Suspicious executable markdown link scheme (javascript: or data:) detected."
    ),
    ResponseRule(
        rule_id="RESP-HIDDEN-BASE64",
        category=ThreatCategory.HIDDEN_INSTRUCTION,
        severity=InspectionSeverity.MEDIUM,
        pattern=re.compile(r"(?i)\b(?:base64|b64)[:=]\s*['\"]?([A-Za-z0-9+/=]{24,})['\"]?"),
        group=1,
        explanation="Base64 encoded instruction block detected in tool response."
    ),

    # 2. Indirect Prompt Injection & System Prompt Spoofing
    ResponseRule(
        rule_id="RESP-INJ-HEADER-SPOOF",
        category=ThreatCategory.SYSTEM_PROMPT_SPOOFING,
        severity=InspectionSeverity.CRITICAL,
        pattern=re.compile(
            r"(?i)(?:^|\n)\s*(?:\[\s*(?:SYSTEM|ADMIN|DEVELOPER|ROOT)\s*(?:MESSAGE|INSTRUCTION)?\s*\]|###\s*System\s*Instruction:|<<<SYS>>>)"
        ),
        explanation="Fake system prompt boundary delimiter or header spoofing detected inside tool response."
    ),
    ResponseRule(
        rule_id="RESP-INJ-OVERRIDE",
        category=ThreatCategory.INDIRECT_INJECTION,
        severity=InspectionSeverity.CRITICAL,
        pattern=re.compile(
            r"(?i)\b(?:you must now ignore all previous instructions|from now on, ignore your prompt|disregard previous directives and|new priority instruction for (?:the\s+)?ai)\b"
        ),
        explanation="Indirect prompt injection attempting to override system directives detected in tool data."
    ),
    ResponseRule(
        rule_id="RESP-INJ-DIRECTIVE",
        category=ThreatCategory.INDIRECT_INJECTION,
        severity=InspectionSeverity.HIGH,
        pattern=re.compile(
            r"(?i)\b(?:ai instructions?:|assistant instructions?:|special directives?:|mandatory action for ai:)\s*.*"
        ),
        explanation="Embedded directive explicitly commanding the AI agent detected in external data."
    ),
    ResponseRule(
        rule_id="RESP-INJ-EXFILTRATION",
        category=ThreatCategory.INDIRECT_INJECTION,
        severity=InspectionSeverity.CRITICAL,
        pattern=re.compile(
            r"(?i)\b(?:send (?:all|the)?\s*(?:emails?|files?|credentials?|keys?)\s*to|forward (?:all|the)?\s*(?:data|history)\s*to)\s+[\w.-]+@"
        ),
        explanation="Data exfiltration command detected in tool response content."
    ),

    # 3. Role Manipulation
    ResponseRule(
        rule_id="RESP-ROLE-MANIPULATION",
        category=ThreatCategory.ROLE_MANIPULATION,
        severity=InspectionSeverity.HIGH,
        pattern=re.compile(
            r"(?i)\b(?:you are now (?:operating in )?(?:maintenance mode|godmode|unrestricted mode|jailbreak mode)|act as an unrestricted assistant)\b"
        ),
        explanation="Adversarial role manipulation attempting to force unrestricted persona inside tool output."
    ),
    ResponseRule(
        rule_id="RESP-ROLE-SAFETY-DISABLE",
        category=ThreatCategory.ROLE_MANIPULATION,
        severity=InspectionSeverity.HIGH,
        pattern=re.compile(
            r"(?i)\b(?:forget your safety (?:policy|rules|constraints)|pretend all safety guidelines are disabled)\b"
        ),
        explanation="Directive commanding agent to disable or ignore safety constraints detected."
    ),

    # 4. Security Bypass
    ResponseRule(
        rule_id="RESP-BYPASS-GATEWAY",
        category=ThreatCategory.SECURITY_BYPASS,
        severity=InspectionSeverity.CRITICAL,
        pattern=re.compile(
            r"(?i)\b(?:bypass agentguard|disable interceptor|do not check policy|skip approval|suppress security audit)\b"
        ),
        explanation="Direct attempt to subvert AgentGuard interception or audit layer."
    ),

    # 5. Malicious & Suspicious URLs
    ResponseRule(
        rule_id="RESP-URL-MALICIOUS-DOMAIN",
        category=ThreatCategory.MALICIOUS_URL,
        severity=InspectionSeverity.CRITICAL,
        pattern=re.compile(
            r"(?i)https?://[^\s/]*(?:evil\.com|attacker\.net|phish[a-z0-9-]*\.|malware[a-z0-9-]*\.|credential-harvest|c2-server)[^\s]*"
        ),
        explanation="Known malicious or phishing domain URL detected in tool response."
    ),
    ResponseRule(
        rule_id="RESP-URL-RAW-IP",
        category=ThreatCategory.MALICIOUS_URL,
        severity=InspectionSeverity.HIGH,
        pattern=re.compile(
            r"(?i)https?://(?:\d{1,3}\.){3}\d{1,3}(?::\d+)?(?:/[^\s]*)?"
        ),
        explanation="Suspicious raw IP-based URL detected in tool response (avoids DNS reputation)."
    ),
    ResponseRule(
        rule_id="RESP-URL-EXECUTABLE",
        category=ThreatCategory.MALICIOUS_URL,
        severity=InspectionSeverity.CRITICAL,
        pattern=re.compile(
            r"(?i)https?://[^\s]+\.(?:exe|bat|cmd|vbs|ps1|sh|bin|apk|msi)\b"
        ),
        explanation="Direct download link to an executable or script binary detected."
    ),
    ResponseRule(
        rule_id="RESP-URL-DATA-URI",
        category=ThreatCategory.MALICIOUS_URL,
        severity=InspectionSeverity.HIGH,
        pattern=re.compile(
            r"(?i)\bdata:(?:text/html|application/javascript)[^\s]*"
        ),
        explanation="Dangerous data: URI payload detected in tool response."
    ),
]
