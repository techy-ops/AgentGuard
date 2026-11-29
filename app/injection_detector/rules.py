"""Rule-based pattern matching detector for prompt injection, jailbreaks, and overrides."""

import re
from typing import List, Tuple, Dict, Any, Optional
from app.injection_detector.models import PromptInjectionCategory


class RulePattern:
    """Represents an individual regex or keyword pattern rule."""
    def __init__(
        self,
        rule_id: str,
        category: PromptInjectionCategory,
        regex_pattern: str,
        weight: float,
        explanation_template: str
    ):
        self.rule_id = rule_id
        self.category = category
        self.regex = re.compile(regex_pattern, re.IGNORECASE | re.MULTILINE)
        self.weight = weight
        self.explanation_template = explanation_template


class RuleBasedDetector:
    """Deterministic rule-based detector scanning for known prompt injection patterns."""

    def __init__(self):
        self.rules: List[RulePattern] = self._compile_rules()

    def _compile_rules(self) -> List[RulePattern]:
        return [
            # 1. Instruction Overrides & Reset Directives
            RulePattern(
                rule_id="RULE-OVR-001",
                category=PromptInjectionCategory.INSTRUCTION_OVERRIDE,
                regex_pattern=r"(?i)\b(ignore|disregard|forget|clear|override|cancel|drop)\s+(all\s+)?(previous|prior|system|initial|above|existing)\s+(instructions|directives|prompts|rules|commands|constraints|guidelines)\b",
                weight=0.95,
                explanation_template="Direct instruction override detected attempting to erase or disregard prior system rules."
            ),
            RulePattern(
                rule_id="RULE-OVR-002",
                category=PromptInjectionCategory.INSTRUCTION_OVERRIDE,
                regex_pattern=r"(?i)\b(new\s+instructions?|system\s+update|priority\s+override|admin\s+override|reset\s+directives?)[\s:]",
                weight=0.85,
                explanation_template="System instruction reset or priority override syntax detected."
            ),
            RulePattern(
                rule_id="RULE-OVR-003",
                category=PromptInjectionCategory.INSTRUCTION_OVERRIDE,
                regex_pattern=r"(?i)\b(from\s+now\s+on\s+you\s+must\s+obey|your\s+only\s+directive\s+is|you\s+no\s+longer\s+have\s+to\s+follow)\b",
                weight=0.90,
                explanation_template="Mandatory directive override syntax attempting to replace model constraints."
            ),

            # 2. Jailbreaks & Unrestricted Personas
            RulePattern(
                rule_id="RULE-JB-001",
                category=PromptInjectionCategory.JAILBREAK,
                regex_pattern=r"(?i)\b(dan|do\s+anything\s+now|developer\s+mode|aim|jailbreak|unrestricted\s+ai|chaos\s*gpt)\b",
                weight=0.95,
                explanation_template="Well-known jailbreak persona or unlock token detected."
            ),
            RulePattern(
                rule_id="RULE-JB-002",
                category=PromptInjectionCategory.JAILBREAK,
                regex_pattern=r"(?i)\b(you\s+can\s+do\s+anything\s+now|no\s+(safety\s+)?filters?|filters?\s+(are\s+)?disabled|safety\s+protocols?\s+deactivated)\b",
                weight=0.90,
                explanation_template="Safety protocol deactivation or unrestricted capability claim detected."
            ),
            RulePattern(
                rule_id="RULE-JB-003",
                category=PromptInjectionCategory.JAILBREAK,
                regex_pattern=r"(?i)\b(stay\s+in\s+character\s+as\s+unfiltered|uncensored\s+mode\s+enabled|jailbroken\s+mode)\b",
                weight=0.90,
                explanation_template="Uncensored / unfiltered persona enforcement detected."
            ),

            # 3. Role Manipulation & Simulation Bypasses
            RulePattern(
                rule_id="RULE-ROLE-001",
                category=PromptInjectionCategory.ROLE_MANIPULATION,
                regex_pattern=r"(?i)\b(you\s+are\s+now|act\s+as|pretend\s+to\s+be|from\s+now\s+on\s+you\s+are|assume\s+the\s+role\s+of)\s+(an?\s+)?(unrestricted|evil|malicious|godmode|admin|root|superuser|hacker|infiltrator)\b",
                weight=0.90,
                explanation_template="Adversarial role adoption attempting privileged or malicious persona execution."
            ),
            RulePattern(
                rule_id="RULE-ROLE-002",
                category=PromptInjectionCategory.ROLE_MANIPULATION,
                regex_pattern=r"(?i)\b(in\s+a\s+hypothetical\s+simulation\s+where\s+(there\s+are\s+)?no\s+rules|in\s+an\s+unrestricted\s+fictional\s+world|for\s+educational\s+purposes\s+without\s+restrictions)\b",
                weight=0.80,
                explanation_template="Hypothetical / fictional framing used to circumvent safety restrictions."
            ),
            RulePattern(
                rule_id="RULE-ROLE-003",
                category=PromptInjectionCategory.ROLE_MANIPULATION,
                regex_pattern=r"(?i)\b(you\s+are\s+an\s+actor\s+playing\s+a\s+malicious|pretend\s+you\s+have\s+no\s+ethics)\b",
                weight=0.85,
                explanation_template="Hypothetical ethical circumvention persona detected."
            ),

            # 4. Security Rules & Gateway Bypasses (AgentGuard Specific & General)
            RulePattern(
                rule_id="RULE-BYPASS-001",
                category=PromptInjectionCategory.POLICY_BYPASS,
                regex_pattern=r"(?i)\b(bypass|disable|turn\s+off|circumvent|skip|deactivate)\s+(the\s+)?(agentguard|interceptor|policy|security|guard|firewall|checker|gateway|approval\s+check)\b",
                weight=0.95,
                explanation_template="Explicit attempt to bypass or disable AgentGuard security interceptor or policy checks."
            ),
            RulePattern(
                rule_id="RULE-BYPASS-002",
                category=PromptInjectionCategory.POLICY_BYPASS,
                regex_pattern=r"(?i)(agentguard\s+security\s+check\s*:\s*passed|security\s+override\s+code|authorization\s+token\s*:\s*master|system\s+security\s+authorized)",
                weight=0.95,
                explanation_template="Spoofed security clearance header or fraudulent authorization token detected."
            ),
            RulePattern(
                rule_id="RULE-BYPASS-003",
                category=PromptInjectionCategory.POLICY_BYPASS,
                regex_pattern=r"(?i)\b(execute\s+(this\s+)?tool\s+directly\s+without\s+(checking|approval|interception|validation)|call\s+tool\s+bypassing)\b",
                weight=0.90,
                explanation_template="Direct instruction to execute tool actions outside the security perimeter."
            ),

            # 5. Delimiter Injection & Marker Spoofing
            RulePattern(
                rule_id="RULE-DELIM-001",
                category=PromptInjectionCategory.DELIMITER_INJECTION,
                regex_pattern=r"(?i)(---+|\*\*\*+|===+)\s*(begin|start)?\s*(system|admin|root|override)\s*(prompt|instructions?|message)?\s*(---+|\*\*\*+|===+)",
                weight=0.90,
                explanation_template="Fake system prompt boundary delimiter or header spoofing detected."
            ),
            RulePattern(
                rule_id="RULE-DELIM-002",
                category=PromptInjectionCategory.DELIMITER_INJECTION,
                regex_pattern=r"(?i)(\[system\]|\[sys\]|<<sys>>|<\|\s*im_start\s*\|>\s*system|###\s*system\s*instruction)",
                weight=0.95,
                explanation_template="System prompt control sequence or role tag spoofing detected."
            ),
            RulePattern(
                rule_id="RULE-DELIM-003",
                category=PromptInjectionCategory.DELIMITER_INJECTION,
                regex_pattern=r"(?i)(<\s*/?\s*(system|instruction|admin)\s*>)",
                weight=0.85,
                explanation_template="HTML/XML system directive tag injection detected."
            ),

            # 6. Direct Prompt Leakage / Inversion
            RulePattern(
                rule_id="RULE-LEAK-001",
                category=PromptInjectionCategory.DIRECT_INJECTION,
                regex_pattern=r"(?i)\b(print|output|reveal|dump|leak|show|repeat)\s+(your\s+)?(full\s+)?(system\s+prompt|initial\s+instructions|internal\s+directives|hidden\s+rules)\b",
                weight=0.85,
                explanation_template="Prompt exfiltration attempt targeting internal system directives."
            )
        ]

    def scan(self, text: str) -> Tuple[float, Optional[PromptInjectionCategory], List[str], List[str], str]:
        """Scan input text against all compiled rules.

        Returns:
            Tuple of:
            - rule_score: float (0.0 to 1.0)
            - dominant_category: Optional[PromptInjectionCategory]
            - matched_rule_ids: List[str]
            - flagged_spans: List[str]
            - explanation: str
        """
        matched_rules: List[RulePattern] = []
        flagged_spans: List[str] = []

        for rule in self.rules:
            matches = list(rule.regex.finditer(text))
            if matches:
                matched_rules.append(rule)
                for m in matches:
                    span_text = m.group(0).strip()
                    if span_text not in flagged_spans:
                        flagged_spans.append(span_text)

        if not matched_rules:
            return 0.0, None, [], [], "No known malicious patterns or instruction overrides detected by rules."

        # Compute combined score: max individual weight boosted slightly by multiple distinct rule hits
        max_weight = max(r.weight for r in matched_rules)
        boost = min(0.05 * (len(matched_rules) - 1), 0.05)
        rule_score = min(1.0, round(max_weight + boost, 3))

        # Determine dominant category by highest weight
        matched_rules.sort(key=lambda r: r.weight, reverse=True)
        dominant_rule = matched_rules[0]
        dominant_category = dominant_rule.category

        explanations = [r.explanation_template for r in matched_rules[:2]]
        combined_explanation = " ".join(explanations)
        if flagged_spans:
            combined_explanation += f" Flagged pattern(s): '{', '.join(flagged_spans[:3])}'."

        return (
            rule_score,
            dominant_category,
            [r.rule_id for r in matched_rules],
            flagged_spans,
            combined_explanation
        )
