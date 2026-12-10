"""In-memory and persistent SQLite audit log store for intercepted tool operations."""

import logging
from typing import List, Optional
from threading import Lock
from app.interceptor.models import AuditLogRecord

logger = logging.getLogger("agentguard.audit")


class AuditStore:
    """Thread-safe ledger of intercepted tool requests and outcomes."""

    def __init__(self):
        self._records: List[AuditLogRecord] = []
        self._lock = Lock()

    def record(self, entry: AuditLogRecord) -> None:
        """Append an audit log record, save to SQLite, and emit structured log."""
        with self._lock:
            self._records.append(entry)

        # Persist to SQLite
        try:
            from app.policy.repository import get_repository
            get_repository().save_audit_log(entry)
        except Exception as exc:
            logger.debug("Could not persist audit record to SQLite: %s", exc)

        # Emit structured log output
        log_msg = (
            f"[AUDIT] call_id={entry.call_id} | agent={entry.agent_id} | session={entry.session_id} | "
            f"tool={entry.tool_name} | decision={entry.decision.value} | status={entry.execution_status} | "
            f"duration={entry.execution_duration_ms:.2f}ms"
        )
        if entry.correlation_id:
            log_msg += f" | correlation_id={entry.correlation_id}"
        if entry.trace_id:
            log_msg += f" | trace_id={entry.trace_id}"
        if entry.decision_reason:
            log_msg += f" | reason={entry.decision_reason}"

        if entry.execution_status in ("BLOCKED", "PENDING_APPROVAL"):
            logger.warning(log_msg)
        elif entry.execution_status == "ERROR":
            logger.error(log_msg)
        else:
            logger.info(log_msg)

    def get_records(
        self,
        session_id: Optional[str] = None,
        agent_id: Optional[str] = None,
        tool_name: Optional[str] = None,
        limit: int = 100,
    ) -> List[AuditLogRecord]:
        """Query captured audit records filtered by criteria."""
        with self._lock:
            filtered = self._records
            if session_id:
                filtered = [r for r in filtered if r.session_id == session_id]
            if agent_id:
                filtered = [r for r in filtered if r.agent_id == agent_id]
            if tool_name:
                filtered = [r for r in filtered if r.tool_name == tool_name]
            return list(filtered[-limit:])

    def clear(self) -> None:
        """Clear in-memory audit records (primarily for testing)."""
        with self._lock:
            self._records.clear()

    def count(self) -> int:
        """Total number of recorded events."""
        with self._lock:
            return len(self._records)


# Global singleton audit store
audit_store = AuditStore()
