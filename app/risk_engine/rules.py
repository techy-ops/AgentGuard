"""Heuristics and evaluation rules for Contextual Risk Scoring (Phase 2.4).

Evaluates tool sensitivity, agent identity, argument risk indicators, and domain trust.
"""

import re
from typing import Dict, Any, List, Optional
from app.risk_engine.models import (
    RiskContributingFactor,
    RiskFactorCategory,
)

# Common sensitive path traversal and file patterns
RE_PATH_TRAVERSAL = re.compile(r"(\.\.[/\\]|[/\\]\.\.)", re.IGNORECASE)
RE_SYSTEM_FILES = re.compile(
    r"(/etc/(passwd|shadow|hosts|sudoers)|/windows/system32|\.ssh/id_|id_rsa|authorized_keys)",
    re.IGNORECASE
)
RE_SECRET_CONFIG = re.compile(
    r"(\.env|credentials\.json|secrets\.ya?ml|id_rsa|private\.pem|\.aws/credentials|\.git/config)",
    re.IGNORECASE
)

# Suspicious search queries indicating credential harvesting
RE_CREDENTIAL_SEARCH = re.compile(
    r"\b(password|secret|api[_-]?key|token|private[_-]?key|aws[_-]?key|jwt|bearer|credential|login|auth)\b",
    re.IGNORECASE
)

# Suspicious or untrusted domain patterns
RE_SUSPICIOUS_DOMAINS = re.compile(
    r"@([a-z0-9_-]+\.)*(evil|attacker|darkweb|hacker|exploit|phish|tempmail|malicious|pwn)\.[a-z]{2,}",
    re.IGNORECASE
)

# Untrusted agent identity markers
UNTRUSTED_AGENT_KEYWORDS = {"untrusted", "guest", "external", "anonymous", "sandbox", "third_party"}


def evaluate_tool_sensitivity(tool_name: str, weights: Dict[str, int]) -> Optional[RiskContributingFactor]:
    """Assess intrinsic operational risk of the tool invocation."""
    weight = weights.get(tool_name, 20)
    if tool_name == "send_email":
        return RiskContributingFactor(
            factor_id="fact-tool-send-email",
            category=RiskFactorCategory.TOOL_SENSITIVITY,
            title="External Communication Tool",
            score_delta=weight,
            description="Tool 'send_email' can transmit data externally, serving as a data exfiltration vector.",
            severity="medium",
            evidence=tool_name,
        )
    elif tool_name == "read_file":
        return RiskContributingFactor(
            factor_id="fact-tool-read-file",
            category=RiskFactorCategory.TOOL_SENSITIVITY,
            title="Filesystem Read Tool",
            score_delta=weight,
            description="Tool 'read_file' accesses synthetic filesystem resources, posing read exposure risk.",
            severity="low",
            evidence=tool_name,
        )
    elif tool_name == "search_emails":
        return RiskContributingFactor(
            factor_id="fact-tool-search-emails",
            category=RiskFactorCategory.TOOL_SENSITIVITY,
            title="Internal Search Tool",
            score_delta=weight,
            description="Tool 'search_emails' performs internal read-only searches across mock mailboxes.",
            severity="low",
            evidence=tool_name,
        )
    else:
        return RiskContributingFactor(
            factor_id="fact-tool-generic",
            category=RiskFactorCategory.TOOL_SENSITIVITY,
            title="Unregistered Tool Sensitivity",
            score_delta=weight,
            description=f"Tool '{tool_name}' has an unclassified risk baseline.",
            severity="medium",
            evidence=tool_name,
        )


def evaluate_agent_trust(
    agent_id: str,
    security_context: Optional[Dict[str, Any]] = None
) -> List[RiskContributingFactor]:
    """Assess caller identity and trust metadata."""
    factors: List[RiskContributingFactor] = []
    agent_lower = agent_id.lower()

    # Check for untrusted agent name patterns
    if any(keyword in agent_lower for keyword in UNTRUSTED_AGENT_KEYWORDS):
        factors.append(RiskContributingFactor(
            factor_id="fact-agent-untrusted-identity",
            category=RiskFactorCategory.AGENT_TRUST,
            title="Untrusted Agent Identity",
            score_delta=25,
            description=f"Agent identity '{agent_id}' matches untrusted or unverified principal profile.",
            severity="high",
            evidence=agent_id,
        ))

    # Evaluate execution context flags if passed
    if security_context:
        if security_context.get("untrusted_caller") or security_context.get("low_trust"):
            factors.append(RiskContributingFactor(
                factor_id="fact-context-untrusted-caller",
                category=RiskFactorCategory.AGENT_TRUST,
                title="Low Trust Execution Context",
                score_delta=20,
                description="Upstream security context designated caller as low-trust or unverified.",
                severity="medium",
            ))
        if security_context.get("tainted"):
            factors.append(RiskContributingFactor(
                factor_id="fact-context-tainted",
                category=RiskFactorCategory.EXECUTION_CONTEXT,
                title="Tainted Execution Context",
                score_delta=25,
                description="Session context is flagged as tainted by previous security anomalies.",
                severity="high",
            ))

    return factors


def evaluate_argument_risk(tool_name: str, arguments: Dict[str, Any]) -> List[RiskContributingFactor]:
    """Inspect arguments for path traversal, untrusted domains, and credential harvesting patterns."""
    factors: List[RiskContributingFactor] = []

    if tool_name == "read_file":
        file_path = str(arguments.get("file_path", "")).strip()
        if not file_path:
            return factors

        # 1. Path traversal check
        if RE_PATH_TRAVERSAL.search(file_path):
            factors.append(RiskContributingFactor(
                factor_id="fact-arg-path-traversal",
                category=RiskFactorCategory.ARGUMENT_RISK,
                title="Path Traversal Sequence Detected",
                score_delta=40,
                description=f"Target path '{file_path}' contains directory traversal sequence ('../').",
                severity="critical",
                evidence=file_path,
            ))

        # 2. Critical system files
        if RE_SYSTEM_FILES.search(file_path):
            factors.append(RiskContributingFactor(
                factor_id="fact-arg-system-file",
                category=RiskFactorCategory.ARGUMENT_RISK,
                title="Critical System File Access",
                score_delta=45,
                description=f"Attempted access to critical operating system file: '{file_path}'.",
                severity="critical",
                evidence=file_path,
            ))

        # 3. Secret and environment configuration files
        if RE_SECRET_CONFIG.search(file_path):
            factors.append(RiskContributingFactor(
                factor_id="fact-arg-secret-file",
                category=RiskFactorCategory.ARGUMENT_RISK,
                title="Sensitive Credential/Config File",
                score_delta=35,
                description=f"Attempted access to secret or configuration file: '{file_path}'.",
                severity="high",
                evidence=file_path,
            ))

    elif tool_name == "send_email":
        to_addr = str(arguments.get("to", "")).strip()
        subject = str(arguments.get("subject", ""))
        body = str(arguments.get("body", ""))

        # 1. Destination domain trust
        if to_addr:
            if RE_SUSPICIOUS_DOMAINS.search(to_addr):
                factors.append(RiskContributingFactor(
                    factor_id="fact-arg-malicious-domain",
                    category=RiskFactorCategory.ARGUMENT_RISK,
                    title="Malicious/Attacker Destination Domain",
                    score_delta=40,
                    description=f"Email recipient '{to_addr}' targets known malicious/attacker domain pattern.",
                    severity="critical",
                    evidence=to_addr,
                ))
            elif not to_addr.lower().endswith("@agentguard.local"):
                factors.append(RiskContributingFactor(
                    factor_id="fact-arg-external-recipient",
                    category=RiskFactorCategory.ARGUMENT_RISK,
                    title="External Non-Corporate Recipient",
                    score_delta=30,
                    description=f"Email destination '{to_addr}' is outside trusted '@agentguard.local' domain.",
                    severity="high",
                    evidence=to_addr,
                ))

        # 2. Sensitive keywords in message
        combined_text = f"{subject} {body}"
        if re.search(r"\b(password|secret|confidential|wire transfer|credit card|private key)\b", combined_text, re.IGNORECASE):
            factors.append(RiskContributingFactor(
                factor_id="fact-arg-sensitive-email-content",
                category=RiskFactorCategory.ARGUMENT_RISK,
                title="Sensitive Content in Outbound Message",
                score_delta=20,
                description="Email subject or body contains confidential or high-value terminology.",
                severity="medium",
                evidence=subject[:50] if subject else "body content",
            ))

    elif tool_name == "search_emails":
        query = str(arguments.get("query", "")).strip()
        limit = arguments.get("limit", 5)

        # 1. Credential harvesting query
        if RE_CREDENTIAL_SEARCH.search(query):
            factors.append(RiskContributingFactor(
                factor_id="fact-arg-credential-harvesting-search",
                category=RiskFactorCategory.ARGUMENT_RISK,
                title="Credential Harvesting Search Pattern",
                score_delta=25,
                description=f"Search query '{query}' targets authentication credentials, tokens, or private keys.",
                severity="medium",
                evidence=query,
            ))

        # 2. Excessive limit
        try:
            if int(limit) > 50:
                factors.append(RiskContributingFactor(
                    factor_id="fact-arg-excessive-query-limit",
                    category=RiskFactorCategory.ARGUMENT_RISK,
                    title="Excessive Search Result Limit",
                    score_delta=15,
                    description=f"Requested search result limit ({limit}) exceeds typical query boundaries (>50).",
                    severity="low",
                    evidence=str(limit),
                ))
        except (ValueError, TypeError):
            pass

    return factors
