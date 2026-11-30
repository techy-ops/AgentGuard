"""Intent Scope Parser — extracts authorized actions from user prompts.

Converts a natural-language user request into a structured AuthorizedScope
using deterministic keyword and pattern matching. No LLM involvement.
"""

import re
import logging
from typing import List, Dict, Any, Optional

from app.intent_verifier.models import (
    AuthorizedScope,
    ScopeActionType,
    IntentScopeConfig,
)

logger = logging.getLogger("agentguard.intent_verifier.parser")

# ---------------------------------------------------------------------------
# Pattern library
# ---------------------------------------------------------------------------

# Maps ScopeActionType to regex patterns that signal that intent
_ACTION_PATTERNS: Dict[ScopeActionType, List[str]] = {
    ScopeActionType.SEARCH: [
        r"\bsearch\b", r"\blook up\b", r"\blook for\b", r"\bfind\b",
        r"\bquery\b", r"\bget information\b", r"\bwhat is\b", r"\bwho is\b",
        r"\bhow (to|do|does|did)\b", r"\btell me about\b", r"\bshow me\b",
        r"\bretrieve\b",
    ],
    ScopeActionType.READ_FILE: [
        r"\bread\b", r"\bopen\b", r"\bload\b", r"\bview\b",
        r"\bshow.*file\b", r"\bget.*file\b", r"\blist.*files?\b",
        r"\bcheck.*file\b", r"\bcontents? of\b",
    ],
    ScopeActionType.WRITE_FILE: [
        r"\bwrite\b", r"\bsave\b", r"\bcreate.*file\b", r"\bupdate.*file\b",
        r"\bmodify.*file\b", r"\bappend\b", r"\bedit.*file\b",
    ],
    ScopeActionType.SEND_EMAIL: [
        r"\bsend.*email\b", r"\bsend.*message\b", r"\bemail.*to\b",
        r"\bmail.*to\b", r"\bforward.*email\b", r"\bcompose.*email\b",
        r"\bsend.*to\b.*@",
    ],
    ScopeActionType.EXECUTE_CODE: [
        r"\brun\b", r"\bexecute\b", r"\bcompile\b", r"\bstart\b",
        r"\blaunch\b", r"\binstall\b", r"\bdeploy\b",
    ],
    ScopeActionType.API_CALL: [
        r"\bapi\b", r"\bfetch.*url\b", r"\bhttp\b", r"\bwebhook\b",
        r"\bcall.*endpoint\b", r"\brequest.*url\b",
    ],
    ScopeActionType.DELETE: [
        r"\bdelete\b", r"\bremove\b", r"\bdrop\b", r"\berase\b",
        r"\bpurge\b", r"\bclean\b",
    ],
    ScopeActionType.ADMIN: [
        r"\badmin\b", r"\bpermission\b", r"\bgrant\b", r"\brevoke\b",
        r"\bconfig\b", r"\bsetting\b", r"\bmanage user\b",
    ],
}

# Tool name → ScopeActionType mapping
_TOOL_TO_ACTION: Dict[str, ScopeActionType] = {
    "web_search": ScopeActionType.SEARCH,
    "search_web": ScopeActionType.SEARCH,
    "read_file": ScopeActionType.READ_FILE,
    "list_files": ScopeActionType.READ_FILE,
    "get_file": ScopeActionType.READ_FILE,
    "write_file": ScopeActionType.WRITE_FILE,
    "create_file": ScopeActionType.WRITE_FILE,
    "update_file": ScopeActionType.WRITE_FILE,
    "send_email": ScopeActionType.SEND_EMAIL,
    "compose_email": ScopeActionType.SEND_EMAIL,
    "run_code": ScopeActionType.EXECUTE_CODE,
    "execute_script": ScopeActionType.EXECUTE_CODE,
    "fetch_url": ScopeActionType.API_CALL,
    "http_request": ScopeActionType.API_CALL,
    "delete_file": ScopeActionType.DELETE,
    "delete_record": ScopeActionType.DELETE,
    "admin_action": ScopeActionType.ADMIN,
}

# Patterns for extracting email addresses from prompts
_EMAIL_RE = re.compile(r"[a-zA-Z0-9_.+-]+@[a-zA-Z0-9-]+\.[a-zA-Z0-9-.]+")

# Patterns for extracting file paths
_PATH_RE = re.compile(r'(?:file://|/|[a-zA-Z]:\\)[^\s"\'<>]+')

# Intent keywords to strip (stopwords)
_STOPWORDS = {
    "the", "a", "an", "is", "it", "in", "on", "at", "for",
    "to", "of", "and", "or", "this", "that", "with", "my",
    "me", "i", "can", "you", "please", "need", "want",
}


# Pattern for SEND: requires explicit send + destination marker
_SEND_PATTERNS = [
    re.compile(r"\bsend\s+(?:an?\s+)?email\s+to\b", re.IGNORECASE),
    re.compile(r"\bemail\s+(?:\w+\s+)?to\b", re.IGNORECASE),
    re.compile(r"\bforward.*?\bemail\b", re.IGNORECASE),
    re.compile(r"\bsend.*?@[a-zA-Z0-9-]+\.[a-zA-Z0-9-.]+", re.IGNORECASE),
    re.compile(r"\bcompose.*?\bemail\b", re.IGNORECASE),
]


class IntentScopeParser:
    """Deterministic parser converting user prompts to AuthorizedScope objects."""

    def __init__(self, config: Optional[IntentScopeConfig] = None):
        self.config = config or IntentScopeConfig()
        # Precompile action patterns
        self._compiled: Dict[ScopeActionType, List[re.Pattern]] = {
            action: [re.compile(pat, re.IGNORECASE) for pat in patterns]
            for action, patterns in _ACTION_PATTERNS.items()
        }

    def parse(
        self,
        user_prompt: str,
        agent_id: str,
        session_id: str,
        permitted_tools: Optional[List[str]] = None,
    ) -> AuthorizedScope:
        """Extract an AuthorizedScope from a natural-language user prompt.

        Args:
            user_prompt: The original user request.
            agent_id: Agent that will execute based on this scope.
            session_id: Session identifier.
            permitted_tools: Explicit tool allowlist (overrides inferred tools).

        Returns:
            AuthorizedScope with permitted actions, tools, recipients, and resources.
        """
        permitted_actions = self._extract_actions(user_prompt)
        inferred_tools = self._infer_tools(permitted_actions)

        # Email send requires explicit send intent
        has_send_intent = any(pat.search(user_prompt) for pat in _SEND_PATTERNS)
        if not has_send_intent and ScopeActionType.SEND_EMAIL in permitted_actions:
            permitted_actions.remove(ScopeActionType.SEND_EMAIL)
            inferred_tools = [t for t in inferred_tools
                              if _TOOL_TO_ACTION.get(t) != ScopeActionType.SEND_EMAIL]

        scope = AuthorizedScope(
            agent_id=agent_id,
            session_id=session_id,
            user_prompt=user_prompt,
            permitted_tools=permitted_tools or inferred_tools,
            permitted_actions=list(permitted_actions),
            permitted_recipients=self._extract_recipients(user_prompt),
            permitted_resources=self._extract_resources(user_prompt),
            intent_keywords=self._extract_keywords(user_prompt),
        )

        logger.debug(
            "Parsed scope %s for session %s: actions=%s, tools=%s",
            scope.id, session_id,
            [a.value for a in scope.permitted_actions],
            scope.permitted_tools,
        )
        return scope

    def _extract_actions(self, prompt: str) -> List[ScopeActionType]:
        actions = []
        for action, patterns in self._compiled.items():
            if any(p.search(prompt) for p in patterns):
                actions.append(action)
        return actions

    def _infer_tools(self, actions: List[ScopeActionType]) -> List[str]:
        inferred = []
        action_set = set(actions)
        for tool, action in _TOOL_TO_ACTION.items():
            if action in action_set:
                inferred.append(tool)
        return inferred

    def _extract_recipients(self, prompt: str) -> List[str]:
        return _EMAIL_RE.findall(prompt)

    def _extract_resources(self, prompt: str) -> List[str]:
        return _PATH_RE.findall(prompt)

    def _extract_keywords(self, prompt: str) -> List[str]:
        words = re.findall(r"\b[a-zA-Z]{3,}\b", prompt.lower())
        return [w for w in words if w not in _STOPWORDS][:20]

    def tool_to_action(self, tool_name: str) -> ScopeActionType:
        """Map a tool name to its ScopeActionType."""
        return _TOOL_TO_ACTION.get(tool_name, ScopeActionType.UNKNOWN)


# Global singleton
scope_parser = IntentScopeParser()
