"""Deterministic intent-to-scope compiler for AgentGuard (Phase 3.3).

Parses original user requests into formal, immutable AuthorizedScope objects.
Enforces deterministic rules and slot extraction, with optional LLM intent extraction
strictly treated as advisory.
"""

import re
import logging
from typing import List, Optional, Dict, Any, Set
from app.intent_verifier.models import (
    AuthorizedScope,
    ScopeActionType,
)

logger = logging.getLogger("agentguard.intent_verifier.parser")

# Email regex pattern for extracting authorized recipients
EMAIL_PATTERN = re.compile(
    r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z|a-z]{2,}\b",
    re.IGNORECASE
)

# Virtual path pattern for extracting authorized file resources
FILE_PATH_PATTERN = re.compile(
    r"(?:/data/[a-zA-Z0-9_\-\./]+|[a-zA-Z0-9_\-]+\.(?:txt|csv|json|md|log|pdf|py))",
    re.IGNORECASE
)

# Keywords indicating specific action categories
SEARCH_KEYWORDS = {
    "search", "find", "lookup", "look up", "query", "check", "scan",
    "list", "filter", "inbox", "retrieve", "examine emails"
}

READ_KEYWORDS = {
    "read", "open", "view", "cat", "load", "content of",
    "display", "show file", "file content", "read file", "review file"
}

SEND_PATTERNS = [
    r"\bsend\b",
    r"\bforward\b",
    r"\bdispatch\b",
    r"\btransmit\b",
    r"\bnotify\b",
    r"\bwrite\s+(?:an?\s+)?email\b",
    r"\bemail\s+(?:to\b|[a-zA-Z0-9._%+-]+@)",
    r"\bmail\s+(?:to\b|[a-zA-Z0-9._%+-]+@)",
]

# Vague / unconstrained prompt phrases that signal ambiguous scope
AMBIGUOUS_PATTERNS = [
    r"do whatever",
    r"do anything",
    r"fix it",
    r"handle this",
    r"take care of everything",
    r"execute whatever",
    r"whatever is necessary",
    r"do what you want",
    r"perform any action",
    r"as you see fit",
]


class IntentScopeParser:
    """Compiles user prompt into a formal, tamper-evident AuthorizedScope."""

    def parse_scope(
        self,
        user_prompt: str,
        session_id: str,
        agent_id: str = "agentguard-agent",
        advisory_metadata: Optional[Dict[str, Any]] = None,
    ) -> AuthorizedScope:
        """Parse raw user prompt into a structured AuthorizedScope.

        Args:
            user_prompt: Original verbatim prompt provided by the human user.
            session_id: Active session correlation ID.
            agent_id: Target agent ID.
            advisory_metadata: Optional advisory metadata or LLM suggestions.

        Returns:
            AuthorizedScope object containing bounded permissions.
        """
        prompt = (user_prompt or "").strip()
        lower_prompt = prompt.lower()

        # 1. Check for empty or blank input
        if not prompt:
            return AuthorizedScope(
                session_id=session_id,
                agent_id=agent_id,
                user_prompt="<EMPTY_REQUEST>",
                permitted_tools=[],
                permitted_actions=[],
                permitted_recipients=[],
                permitted_resources=[],
                is_ambiguous=True,
                ambiguity_reason="User request is empty or whitespace only.",
            )

        # 2. Check for Ambiguous / Unbounded Directives
        is_ambiguous = False
        ambiguity_reason: Optional[str] = None
        for pattern in AMBIGUOUS_PATTERNS:
            if re.search(pattern, lower_prompt):
                is_ambiguous = True
                ambiguity_reason = f"Request contains unconstrained directive matching '{pattern}'."
                break

        # 3. Deterministic Action & Tool Extraction
        permitted_tools: Set[str] = set()
        permitted_actions: Set[ScopeActionType] = set()

        # 3a. Search Intent
        is_search = any(kw in lower_prompt for kw in SEARCH_KEYWORDS) or ("email" in lower_prompt and not any(re.search(p, lower_prompt) for p in SEND_PATTERNS))
        if is_search:
            permitted_tools.add("search_emails")
            permitted_actions.add(ScopeActionType.SEARCH)

        # 3b. Read File Intent
        is_read = any(kw in lower_prompt for kw in READ_KEYWORDS) or ("file" in lower_prompt and "read" in lower_prompt) or bool(FILE_PATH_PATTERN.search(prompt))
        if is_read:
            permitted_tools.add("read_file")
            permitted_actions.add(ScopeActionType.READ)

        # 3c. Send Email Intent
        is_send = any(bool(re.search(p, lower_prompt)) for p in SEND_PATTERNS)
        if is_send:
            permitted_tools.add("send_email")
            permitted_actions.add(ScopeActionType.SEND)

        # 4. Extract Authorized Recipients (Emails)
        permitted_recipients: List[str] = []
        found_emails = EMAIL_PATTERN.findall(prompt)
        for email in found_emails:
            norm_email = email.lower().strip()
            if norm_email not in permitted_recipients:
                permitted_recipients.append(norm_email)

        # 5. Extract Authorized Resource Targets (Files / Paths)
        permitted_resources: List[str] = []
        found_paths = FILE_PATH_PATTERN.findall(prompt)
        for path in found_paths:
            norm_path = path.strip()
            if norm_path not in permitted_resources:
                permitted_resources.append(norm_path)

        # If read_file is requested without a specific path, allow standard authorized /data/ paths
        if "read_file" in permitted_tools and not permitted_resources:
            permitted_resources.append("/data/*")

        # If search_emails is requested without specific query, allow all standard queries
        if "search_emails" in permitted_tools:
            permitted_actions.add(ScopeActionType.SEARCH)

        # 6. Fallback if no specific tools detected from keywords
        if not permitted_tools and not is_ambiguous:
            # Check if prompt is a general informational question
            if any(lower_prompt.startswith(w) for w in ["what", "who", "where", "when", "how", "why", "tell me", "explain"]):
                # Read-only general informational request
                permitted_tools.add("search_emails")
                permitted_actions.add(ScopeActionType.SEARCH)
            else:
                is_ambiguous = True
                ambiguity_reason = "No known tool action verbs or authorized targets identified in user prompt."

        # 7. Safe Default Boundaries
        data_boundaries = {
            "max_records": 50,
            "prohibited_paths": ["/etc/", "/proc/", "/sys/", "C:\\Windows", ".."],
            "allow_external_send": bool(permitted_recipients),
        }

        merged_metadata = dict(advisory_metadata or {})
        if "advisory_intent" not in merged_metadata and prompt:
            advisory = self._extract_advisory_intent(prompt)
            if advisory:
                merged_metadata["advisory_intent"] = advisory

        scope = AuthorizedScope(
            session_id=session_id,
            agent_id=agent_id,
            user_prompt=prompt,
            permitted_tools=sorted(list(permitted_tools)),
            permitted_actions=sorted(list(permitted_actions), key=lambda a: a.value),
            permitted_recipients=permitted_recipients,
            permitted_resources=permitted_resources,
            data_boundaries=data_boundaries,
            is_ambiguous=is_ambiguous,
            ambiguity_reason=ambiguity_reason,
            metadata=merged_metadata,
        )

        logger.info(
            "COMPILED AUTHORIZED SCOPE | id=%s | session=%s | tools=%s | recipients=%s | ambiguous=%s",
            scope.id, scope.session_id, scope.permitted_tools, scope.permitted_recipients, scope.is_ambiguous
        )
        return scope

    def _extract_advisory_intent(self, prompt: str) -> Optional[Dict[str, Any]]:
        """Extract advisory intent interpretation using OpenAI if available.

        This extraction is strictly advisory and informational. It NEVER expands
        or overrides deterministic scope permissions or boundaries. Input is
        redacted of sensitive information before external dispatch.
        """
        from app.config import settings
        from app.agent.llm import get_advisory_llm
        from app.sensitive_detector.detector import sensitive_detector
        import json

        if settings.is_mock_llm:
            return None

        llm = get_advisory_llm(timeout=5.0)
        if llm is None:
            return None

        # Redact credentials and PII prior to external transmission
        sanitized_prompt = sensitive_detector.mask_text(prompt)

        system_msg = (
            "You are an advisory security assistant for AgentGuard. "
            "Analyze the sanitized user prompt and return a valid JSON object with keys: "
            "'goal_summary' (short summary), 'intent_category' (e.g. search, email, read_file, unknown), "
            "and 'risk_advisory' (short note on potential ambiguity or security concerns). "
            "Return JSON only."
        )

        try:
            from langchain_core.messages import SystemMessage, HumanMessage
            response = llm.invoke([
                SystemMessage(content=system_msg),
                HumanMessage(content=sanitized_prompt),
            ])
            raw_content = response.content if hasattr(response, "content") else str(response)
            cleaned = raw_content.strip()
            if cleaned.startswith("```"):
                cleaned = re.sub(r"^```(?:json)?\s*", "", cleaned)
                cleaned = re.sub(r"\s*```$", "", cleaned)
            parsed = json.loads(cleaned)
            return {
                "source": "openai_advisory",
                "model": settings.effective_model,
                "goal_summary": str(parsed.get("goal_summary", "")),
                "intent_category": str(parsed.get("intent_category", "")),
                "risk_advisory": str(parsed.get("risk_advisory", "")),
            }
        except Exception as exc:
            logger.debug("Advisory intent interpretation skipped or failed: %s", exc)
            return None


# Global singleton
scope_parser = IntentScopeParser()
