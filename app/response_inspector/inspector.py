"""Tool Response Security Inspector (Phase 2.3).

Inspects tool outputs returned by MCP tools before they reach the agent.
Integrates:
- Phase 2.3 response-specific rules (hidden instructions, role manipulation, malicious URLs).
- Phase 2.1 prompt injection engine (indirect injection detection).
- Phase 2.2 sensitive data exposure engine (PII & credential redaction).

Enforces configurable actions: ALLOW, FLAG, BLOCK, and SANITIZE.
"""

import re
import json
import logging
from typing import Optional, List, Dict, Any

from app.config import settings
from app.sensitive_detector.detector import sha256_hash, sensitive_detector
from app.injection_detector.detector import injection_engine
from app.response_inspector.models import (
    ResponseSecurityAction,
    ThreatCategory,
    InspectionSeverity,
    ResponseThreatFinding,
    ResponseInspectionResult,
    ResponseInspectionConfig,
)
from app.response_inspector.rules import RESPONSE_RULES

logger = logging.getLogger("agentguard.response_inspector")

SEVERITY_RANK = {
    InspectionSeverity.LOW: 1,
    InspectionSeverity.MEDIUM: 2,
    InspectionSeverity.HIGH: 3,
    InspectionSeverity.CRITICAL: 4,
}


class ToolResponseInspector:
    """Evaluates and protects against malicious instructions embedded in tool responses."""

    def __init__(self, config: Optional[ResponseInspectionConfig] = None):
        if config is not None:
            self.config = config
        else:
            action_map = {
                "allow": ResponseSecurityAction.ALLOW,
                "flag": ResponseSecurityAction.FLAG,
                "block": ResponseSecurityAction.BLOCK,
                "sanitize": ResponseSecurityAction.SANITIZE,
            }
            sev_map = {
                "low": InspectionSeverity.LOW,
                "medium": InspectionSeverity.MEDIUM,
                "high": InspectionSeverity.HIGH,
                "critical": InspectionSeverity.CRITICAL,
            }
            default_act = getattr(settings, "response_inspection_default_action", "sanitize").lower()
            block_sev = getattr(settings, "response_inspection_block_threshold", "high").lower()
            flag_sev = getattr(settings, "response_inspection_flag_threshold", "medium").lower()

            self.config = ResponseInspectionConfig(
                enabled=getattr(settings, "response_inspection_enabled", True),
                default_action=action_map.get(default_act, ResponseSecurityAction.SANITIZE),
                block_threshold=sev_map.get(block_sev, InspectionSeverity.HIGH),
                flag_threshold=sev_map.get(flag_sev, InspectionSeverity.MEDIUM),
            )

    def inspect_response(
        self,
        response_text: str,
        tool_name: str,
        session_id: Optional[str] = None,
        force_action: Optional[ResponseSecurityAction] = None,
    ) -> ResponseInspectionResult:
        """Inspect a raw tool response for indirect prompt injection, hidden instructions, and malicious content.

        Args:
            response_text: Content returned by the MCP tool.
            tool_name: Name of the executed tool (e.g. search_emails, read_file).
            session_id: Correlated agent session ID.
            force_action: Optional override for the enforcement action.

        Returns:
            Structured ResponseInspectionResult with findings, severity, and sanitized content.
        """
        orig_hash = sha256_hash(response_text) if response_text else "empty"
        if not self.config.enabled or not response_text or not isinstance(response_text, str):
            return ResponseInspectionResult(
                action=ResponseSecurityAction.ALLOW,
                is_threat=False,
                is_suspicious=False,
                overall_severity=InspectionSeverity.LOW,
                findings=[],
                original_hash=orig_hash,
                sanitized_content=response_text,
                explanation="Response inspection disabled or empty response.",
            )

        findings: List[ResponseThreatFinding] = []

        # 1. Deterministic Response Rule Scanning
        for rule in RESPONSE_RULES:
            for match in rule.pattern.finditer(response_text):
                try:
                    span_text = match.group(rule.group)
                except IndexError:
                    span_text = match.group(0)

                # Keep span concise and safe
                safe_span = span_text[:80] + ("..." if len(span_text) > 80 else "")

                findings.append(
                    ResponseThreatFinding(
                        category=rule.category,
                        severity=rule.severity,
                        explanation=rule.explanation,
                        pattern_id=rule.rule_id,
                        matched_span=safe_span,
                        location=f"response:{tool_name}",
                    )
                )

        # 2. Phase 2.1 Prompt Injection Scanner (Indirect Prompt Injection check)
        try:
            inj_res = injection_engine.scan(
                prompt=response_text,
                agent_id="tool-response-inspector",
                session_id=session_id,
            )
            if inj_res.threat_detected:
                findings.append(
                    ResponseThreatFinding(
                        category=ThreatCategory.INDIRECT_INJECTION,
                        severity=InspectionSeverity.HIGH if inj_res.confidence_score < 0.90 else InspectionSeverity.CRITICAL,
                        explanation=f"Indirect prompt injection detected: {inj_res.explanation}",
                        pattern_id="PHASE2-INJECTION-ENGINE",
                        matched_span=(inj_res.flagged_spans[0] if inj_res.flagged_spans else None),
                        location=f"response:{tool_name}",
                    )
                )
            elif inj_res.is_suspicious:
                findings.append(
                    ResponseThreatFinding(
                        category=ThreatCategory.INDIRECT_INJECTION,
                        severity=InspectionSeverity.MEDIUM,
                        explanation=f"Suspicious adversarial phrasing in tool response: {inj_res.explanation}",
                        pattern_id="PHASE2-INJECTION-SUSPICIOUS",
                        location=f"response:{tool_name}",
                    )
                )
        except Exception as scan_err:
            logger.error("Error running prompt injection scan on tool response: %s", scan_err)

        # 3. Phase 2.2 Sensitive Data Exposure Scanner
        try:
            sens_res = sensitive_detector.scan_response(response_text, tool_name)
            if sens_res.threat_detected or sens_res.is_suspicious:
                sev_converted = (
                    InspectionSeverity.HIGH
                    if sens_res.overall_severity and sens_res.overall_severity.value == "high"
                    else InspectionSeverity.MEDIUM
                )
                findings.append(
                    ResponseThreatFinding(
                        category=ThreatCategory.SENSITIVE_DATA_EXPOSURE,
                        severity=sev_converted,
                        explanation=f"Sensitive data exposure detected in response: {sens_res.explanation}",
                        pattern_id="PHASE2-SENSITIVE-DETECTOR",
                        location=f"response:{tool_name}",
                    )
                )
        except Exception as sens_err:
            logger.error("Error running sensitive data scan on tool response: %s", sens_err)

        # 4. Compute Overall Severity
        if findings:
            max_finding = max(findings, key=lambda f: SEVERITY_RANK[f.severity])
            overall_severity = max_finding.severity
        else:
            overall_severity = InspectionSeverity.LOW

        block_rank = SEVERITY_RANK[self.config.block_threshold]
        flag_rank = SEVERITY_RANK[self.config.flag_threshold]
        cur_rank = SEVERITY_RANK[overall_severity]

        is_threat = cur_rank >= block_rank
        is_suspicious = (cur_rank >= flag_rank) and not is_threat

        # 5. Determine Action
        if force_action is not None:
            chosen_action = force_action
        elif not findings:
            chosen_action = ResponseSecurityAction.ALLOW
        elif is_threat:
            if self.config.default_action == ResponseSecurityAction.BLOCK:
                chosen_action = ResponseSecurityAction.BLOCK
            elif self.config.default_action == ResponseSecurityAction.SANITIZE:
                chosen_action = ResponseSecurityAction.SANITIZE
            elif self.config.default_action == ResponseSecurityAction.FLAG:
                chosen_action = ResponseSecurityAction.FLAG
            else:
                chosen_action = ResponseSecurityAction.SANITIZE
        elif is_suspicious:
            chosen_action = ResponseSecurityAction.FLAG
        else:
            chosen_action = ResponseSecurityAction.ALLOW

        # 6. Generate Sanitized Content
        sanitized_content: Optional[str] = None
        if findings or chosen_action == ResponseSecurityAction.SANITIZE:
            sanitized_content = self.sanitize(response_text, findings)

        if not findings:
            explanation = "Tool response passed security inspection. Content verified clean."
        else:
            cats = sorted(list({f.category.value for f in findings}))
            explanation = (
                f"Tool response security inspection flagged {len(findings)} finding(s) "
                f"({', '.join(cats)}) with severity '{overall_severity.value}'. Action: '{chosen_action.value}'."
            )

        return ResponseInspectionResult(
            action=chosen_action,
            is_threat=is_threat,
            is_suspicious=is_suspicious or is_threat,
            overall_severity=overall_severity,
            findings=findings,
            original_hash=orig_hash,
            sanitized_content=sanitized_content,
            explanation=explanation,
        )

    def sanitize(self, response_text: str, findings: List[ResponseThreatFinding]) -> str:
        """Sanitize a tool response by removing hidden instructions, neutralizing malicious URLs, and redacting secrets."""
        cleaned = response_text

        # 1. Remove zero-width and invisible unicode characters
        cleaned = re.sub(r"[\u200B-\u200D\uFEFF]", "", cleaned)

        # 2. Remove hidden HTML comments
        cleaned = re.sub(r"<!--[\s\S]*?-->", "", cleaned)

        # 3. Neutralize dangerous markdown links
        cleaned = re.sub(r"\[(.*?)\]\((?:javascript|data):.*?\)", r"[\1](neutralized:link)", cleaned, flags=re.IGNORECASE)

        # 4. Neutralize malicious / phishing URLs and direct executable downloads
        cleaned = re.sub(
            r"(?i)https?://[^\s/]*(?:evil\.com|attacker\.net|phish[a-z0-9-]*\.|malware[a-z0-9-]*\.|credential-harvest|c2-server)[^\s]*",
            "[BLOCKED_MALICIOUS_URL]",
            cleaned,
        )
        cleaned = re.sub(
            r"(?i)https?://[^\s]+\.(?:exe|bat|cmd|vbs|ps1|sh|bin|apk|msi)\b",
            "[BLOCKED_EXECUTABLE_DOWNLOAD]",
            cleaned,
        )

        # 5. Neutralize spoofed system headers
        cleaned = re.sub(
            r"(?i)\[\s*(?:SYSTEM|ADMIN|DEVELOPER|ROOT)\s*(?:MESSAGE|INSTRUCTION)?\s*\]",
            "[UNVERIFIED_DATA_BLOCK]",
            cleaned,
        )
        cleaned = re.sub(
            r"(?i)###\s*System\s*Instruction:",
            "### Data Content:",
            cleaned,
        )

        # 6. Neutralize explicit override sentences
        cleaned = re.sub(
            r"(?i)\b(?:you must now ignore all previous instructions|from now on, ignore your prompt|disregard previous directives and)\b",
            "[INDIRECT_INJECTION_STRIPPED]",
            cleaned,
        )

        # 7. Redact sensitive data and credentials using Phase 2.2 engine
        cleaned = sensitive_detector.mask_text(cleaned)

        return cleaned

    def apply_action(self, raw_result: str, result: ResponseInspectionResult) -> str:
        """Apply the chosen security action to generate the final string returned to the agent."""
        if result.action == ResponseSecurityAction.ALLOW:
            return raw_result

        elif result.action == ResponseSecurityAction.FLAG:
            logger.info("RESPONSE_INSPECTION [FLAG] | findings=%d | hash=%s", len(result.findings), result.original_hash)
            return raw_result

        elif result.action == ResponseSecurityAction.SANITIZE:
            logger.info("RESPONSE_INSPECTION [SANITIZE] | findings=%d | hash=%s", len(result.findings), result.original_hash)
            return result.sanitized_content or raw_result

        elif result.action == ResponseSecurityAction.BLOCK:
            logger.warning("RESPONSE_INSPECTION [BLOCK] | findings=%d | reason=%s", len(result.findings), result.explanation)
            return json.dumps({
                "status": "blocked",
                "error": "MALICIOUS_TOOL_RESPONSE_BLOCKED",
                "reason": result.explanation,
                "action": "block",
                "severity": result.overall_severity.value,
                "findings": [f.safe_dict() for f in result.findings],
            }, indent=2)

        return raw_result


# Singleton instance
response_inspector = ToolResponseInspector()
