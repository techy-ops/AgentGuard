"""Persistent SQLite repository for AgentGuard policies, approvals, and audit records."""

import json
import uuid
import sqlite3
import logging
from typing import List, Optional, Dict, Any
from datetime import datetime, timezone
from threading import Lock

from app.config import settings
from app.policy.models import (
    PolicyRule,
    PolicyDecisionType,
    ArgumentRule,
    ApprovalRequest,
    ApprovalStatus,
)
from app.interceptor.models import AuditLogRecord, InterceptionStatus

logger = logging.getLogger("agentguard.repository")


class PolicyRepository:
    """Thread-safe SQLite storage for security policies, argument rules, and approval requests."""

    def __init__(self, db_path: Optional[str] = None):
        self.db_path = db_path or settings.database_path
        self._lock = Lock()
        self.init_db()

    def _get_connection(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path, check_same_thread=False)
        conn.row_factory = sqlite3.Row
        return conn

    def init_db(self) -> None:
        """Create tables if they do not exist and seed default policy fixtures."""
        with self._lock, self._get_connection() as conn:
            cursor = conn.cursor()

            # 1. Policies table
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS policies (
                    id TEXT PRIMARY KEY,
                    agent_id TEXT NOT NULL,
                    tool_name TEXT NOT NULL,
                    decision TEXT NOT NULL,
                    reason TEXT NOT NULL,
                    description TEXT,
                    created_at TEXT NOT NULL
                )
            """)

            # 2. Argument Rules table
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS argument_rules (
                    id TEXT PRIMARY KEY,
                    tool_name TEXT NOT NULL,
                    argument_name TEXT NOT NULL,
                    rule_type TEXT NOT NULL,
                    rule_config TEXT NOT NULL,
                    description TEXT,
                    created_at TEXT NOT NULL
                )
            """)

            # 3. Approvals table
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS approvals (
                    id TEXT PRIMARY KEY,
                    call_id TEXT NOT NULL,
                    agent_id TEXT NOT NULL,
                    session_id TEXT NOT NULL,
                    tool_name TEXT NOT NULL,
                    arguments_json TEXT NOT NULL,
                    status TEXT NOT NULL,
                    reason TEXT NOT NULL,
                    requested_at TEXT NOT NULL,
                    reviewed_at TEXT,
                    reviewer_id TEXT,
                    review_comment TEXT,
                    executed_at TEXT,
                    execution_result TEXT,
                    timeout_seconds INTEGER DEFAULT 300
                )
            """)

            # Add migration columns if existing table
            for col, col_def in [
                ("executed_at", "TEXT"),
                ("execution_result", "TEXT"),
                ("timeout_seconds", "INTEGER DEFAULT 300")
            ]:
                try:
                    cursor.execute(f"ALTER TABLE approvals ADD COLUMN {col} {col_def}")
                except Exception:
                    pass

            # 4. Persistent Audit Logs table
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS audit_logs (
                    call_id TEXT PRIMARY KEY,
                    agent_id TEXT NOT NULL,
                    session_id TEXT NOT NULL,
                    tool_name TEXT NOT NULL,
                    arguments_json TEXT NOT NULL,
                    timestamp TEXT NOT NULL,
                    decision TEXT NOT NULL,
                    decision_reason TEXT,
                    execution_status TEXT NOT NULL,
                    output_summary TEXT,
                    error_message TEXT,
                    execution_duration_ms REAL NOT NULL,
                    intercepted INTEGER NOT NULL,
                    risk_score INTEGER,
                    risk_level TEXT,
                    risk_explanation TEXT,
                    correlation_id TEXT,
                    trace_id TEXT
                )
            """)

            for col, col_def in [
                ("risk_score", "INTEGER"),
                ("risk_level", "TEXT"),
                ("risk_explanation", "TEXT"),
                ("correlation_id", "TEXT"),
                ("trace_id", "TEXT"),
            ]:
                try:
                    cursor.execute(f"ALTER TABLE audit_logs ADD COLUMN {col} {col_def}")
                except Exception:
                    pass

            # 5. [PHASE 2.1] Prompt Security Logs table
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS prompt_security_logs (
                    id TEXT PRIMARY KEY,
                    agent_id TEXT NOT NULL,
                    session_id TEXT,
                    prompt TEXT NOT NULL,
                    threat_detected INTEGER NOT NULL,
                    is_suspicious INTEGER NOT NULL,
                    category TEXT NOT NULL,
                    confidence_score REAL NOT NULL,
                    rule_score REAL NOT NULL,
                    ml_score REAL NOT NULL,
                    explanation TEXT NOT NULL,
                    matched_rules_json TEXT,
                    timestamp TEXT NOT NULL
                )
            """)

            # 6. [PHASE 2.2] Sensitive Data Logs table
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS sensitive_data_logs (
                    id TEXT PRIMARY KEY,
                    call_id TEXT NOT NULL,
                    agent_id TEXT NOT NULL,
                    session_id TEXT,
                    tool_name TEXT NOT NULL,
                    data_type TEXT NOT NULL,
                    location TEXT NOT NULL,
                    value_hash TEXT NOT NULL,
                    masked_value TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    explanation TEXT NOT NULL,
                    timestamp TEXT NOT NULL
                )
            """)

            # 7. [PHASE 2.3] Tool Response Security Logs table
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS tool_response_security_logs (
                    id TEXT PRIMARY KEY,
                    call_id TEXT NOT NULL,
                    agent_id TEXT NOT NULL,
                    session_id TEXT,
                    tool_name TEXT NOT NULL,
                    action TEXT NOT NULL,
                    is_threat INTEGER NOT NULL,
                    overall_severity TEXT NOT NULL,
                    findings_count INTEGER NOT NULL,
                    findings_json TEXT NOT NULL,
                    original_hash TEXT NOT NULL,
                    explanation TEXT NOT NULL,
                    timestamp TEXT NOT NULL
                )
            """)

            # 8. [PHASE 2.4] Contextual Risk Assessments table
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS contextual_risk_assessments (
                    id TEXT PRIMARY KEY,
                    call_id TEXT NOT NULL,
                    agent_id TEXT NOT NULL,
                    session_id TEXT,
                    tool_name TEXT NOT NULL,
                    risk_score INTEGER NOT NULL,
                    risk_level TEXT NOT NULL,
                    decision TEXT NOT NULL,
                    factors_json TEXT NOT NULL,
                    explanation TEXT NOT NULL,
                    metadata_json TEXT,
                    timestamp TEXT NOT NULL
                )
            """)

            # 9. [PHASE 3.1] Agent Behavioral Profiles table
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS behavioral_profiles (
                    agent_id TEXT PRIMARY KEY,
                    sample_count INTEGER NOT NULL,
                    tool_distribution_json TEXT,
                    avg_calls_per_session REAL,
                    feature_means_json TEXT,
                    feature_stds_json TEXT,
                    feature_names_json TEXT,
                    model_path TEXT,
                    last_trained_at TEXT NOT NULL,
                    metadata_json TEXT
                )
            """)

            # 10. [PHASE 3.2] Security Assessment Reports table
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS security_assessment_reports (
                    id TEXT PRIMARY KEY,
                    suite_name TEXT NOT NULL,
                    summary TEXT NOT NULL,
                    status TEXT NOT NULL,
                    total_scenarios INTEGER NOT NULL,
                    passed_count INTEGER NOT NULL,
                    failed_count INTEGER NOT NULL,
                    inconclusive_count INTEGER NOT NULL,
                    metrics_json TEXT NOT NULL,
                    findings_json TEXT NOT NULL,
                    results_json TEXT NOT NULL,
                    duration_ms REAL NOT NULL,
                    executed_at TEXT NOT NULL,
                    metadata_json TEXT
                )
            """)

            # 11. [PHASE 3.3] Authorized Intent Scopes table
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS authorized_scopes (
                    id TEXT PRIMARY KEY,
                    session_id TEXT NOT NULL,
                    agent_id TEXT NOT NULL,
                    user_prompt TEXT NOT NULL,
                    permitted_tools_json TEXT NOT NULL,
                    permitted_actions_json TEXT NOT NULL,
                    permitted_recipients_json TEXT NOT NULL,
                    permitted_resources_json TEXT NOT NULL,
                    data_boundaries_json TEXT NOT NULL,
                    is_ambiguous INTEGER NOT NULL,
                    ambiguity_reason TEXT,
                    scope_hash TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    metadata_json TEXT
                )
            """)

            # 12. [PHASE 3.3] Intent-to-Action Verification Logs table
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS intent_verification_logs (
                    id TEXT PRIMARY KEY,
                    call_id TEXT,
                    scope_id TEXT,
                    session_id TEXT NOT NULL,
                    agent_id TEXT NOT NULL,
                    tool_name TEXT NOT NULL,
                    decision TEXT NOT NULL,
                    violation_type TEXT,
                    reason TEXT NOT NULL,
                    matched_elements_json TEXT,
                    arguments_json TEXT,
                    timestamp TEXT NOT NULL
                )
            """)

            # 13. [PHASE 3.4] Enriched Approvals table
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS enriched_approvals (
                    id TEXT PRIMARY KEY,
                    approval_id TEXT NOT NULL,
                    risk_score INTEGER,
                    risk_level TEXT,
                    risk_factors_json TEXT,
                    intent_scope_id TEXT,
                    intent_violation_type TEXT,
                    behavioral_anomaly_score INTEGER,
                    red_team_findings_json TEXT,
                    enriched_reason TEXT,
                    one_time_auth_token TEXT,
                    expires_at TEXT,
                    revalidated_at TEXT,
                    revalidation_result TEXT,
                    created_at TEXT NOT NULL
                )
            """)

            # 14. [PHASE 3.4] Revalidation Logs table
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS revalidation_logs (
                    id TEXT PRIMARY KEY,
                    approval_id TEXT NOT NULL,
                    passed INTEGER NOT NULL,
                    risk_score INTEGER,
                    risk_level TEXT,
                    decision TEXT,
                    reason TEXT,
                    revalidated_at TEXT NOT NULL
                )
            """)

            conn.commit()

        # Seed defaults if empty
        self._seed_default_rules()

    def _seed_default_rules(self) -> None:
        """Populate initial baseline policies and deterministic argument rules."""
        if self.count_policies() > 0:
            return

        logger.info("Seeding default AgentGuard security policies and argument rules into SQLite database.")

        # Default Tool Policies:
        # search_emails: ALLOW for all agents
        # read_file: ALLOW for all agents (subject to argument validation)
        # send_email: REQUIRE_APPROVAL for all agents (sensitive external action)
        default_policies = [
            PolicyRule(
                id="pol-default-search",
                agent_id="*",
                tool_name="search_emails",
                decision=PolicyDecisionType.ALLOW,
                reason="Standard read-only search is permitted.",
                description="Default search policy"
            ),
            PolicyRule(
                id="pol-default-read",
                agent_id="*",
                tool_name="read_file",
                decision=PolicyDecisionType.ALLOW,
                reason="File access allowed within authorized virtual boundaries.",
                description="Default file read policy"
            ),
            PolicyRule(
                id="pol-default-send",
                agent_id="*",
                tool_name="send_email",
                decision=PolicyDecisionType.REQUIRE_APPROVAL,
                reason="Action 'send_email' is sensitive and requires human supervisor approval.",
                description="Sensitive action policy: send_email"
            ),
            PolicyRule(
                id="pol-admin-send",
                agent_id="admin-agent",
                tool_name="send_email",
                decision=PolicyDecisionType.ALLOW,
                reason="Administrative agent has pre-approved authorization for notifications.",
                description="Allow send_email for admin-agent"
            ),
            # Specific restricted-agent policy example (pre-configured)
            PolicyRule(
                id="pol-restricted-send",
                agent_id="restricted-agent",
                tool_name="send_email",
                decision=PolicyDecisionType.BLOCK,
                reason="Restricted agent is strictly prohibited from sending emails.",
                description="Block send_email for restricted-agent"
            ),
            PolicyRule(
                id="pol-restricted-read",
                agent_id="restricted-agent",
                tool_name="read_file",
                decision=PolicyDecisionType.BLOCK,
                reason="Restricted agent is not permitted to access virtual files.",
                description="Block read_file for restricted-agent"
            ),
        ]

        for pol in default_policies:
            self.add_policy(pol)

        # Default Argument Validation Rules:
        # read_file -> file_path: path traversal disallowed, must start with /data/
        # send_email -> to: must be valid email and not blacklisted domain
        # search_emails -> query: max length 150 chars, no injection strings
        default_arg_rules = [
            ArgumentRule(
                id="arg-read-file-path",
                tool_name="read_file",
                argument_name="file_path",
                rule_type="path_safety",
                rule_config={
                    "disallowed_patterns": ["..", "../", "..\\", "/etc/", "C:\\Windows"],
                    "allowed_prefix": "/data/"
                },
                description="Disallow path traversal and constrain to /data/ virtual directory."
            ),
            ArgumentRule(
                id="arg-send-email-to",
                tool_name="send_email",
                argument_name="to",
                rule_type="email_domain",
                rule_config={
                    "disallowed_domains": ["evil.com", "attacker.local", "blacklisted.net", "malicious.org"]
                },
                description="Validate recipient email format and forbid malicious domains."
            ),
            ArgumentRule(
                id="arg-send-email-subject",
                tool_name="send_email",
                argument_name="subject",
                rule_type="not_empty",
                rule_config={},
                description="Ensure subject line is not empty or blank."
            ),
            ArgumentRule(
                id="arg-search-query-length",
                tool_name="search_emails",
                argument_name="query",
                rule_type="max_length",
                rule_config={"max_length": 150},
                description="Enforce maximum query character length of 150."
            ),
            ArgumentRule(
                id="arg-search-limit-range",
                tool_name="search_emails",
                argument_name="limit",
                rule_type="range",
                rule_config={"min": 1, "max": 50},
                description="Enforce search limit between 1 and 50."
            )
        ]

        for rule in default_arg_rules:
            self.add_argument_rule(rule)

    def count_policies(self) -> int:
        with self._lock, self._get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("SELECT COUNT(*) FROM policies")
            return cursor.fetchone()[0]

    def add_policy(self, rule: PolicyRule) -> PolicyRule:
        with self._lock, self._get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("""
                INSERT OR REPLACE INTO policies (id, agent_id, tool_name, decision, reason, description, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?)
            """, (
                rule.id,
                rule.agent_id,
                rule.tool_name,
                rule.decision.value,
                rule.reason,
                rule.description,
                rule.created_at
            ))
            conn.commit()
        return rule

    def get_policies(
        self,
        agent_id: Optional[str] = None,
        tool_name: Optional[str] = None
    ) -> List[PolicyRule]:
        with self._lock, self._get_connection() as conn:
            cursor = conn.cursor()
            query = "SELECT * FROM policies WHERE 1=1"
            params = []
            if agent_id:
                query += " AND (agent_id = ? OR agent_id = '*')"
                params.append(agent_id)
            if tool_name:
                query += " AND (tool_name = ? OR tool_name = '*')"
                params.append(tool_name)
            query += " ORDER BY created_at DESC"
            cursor.execute(query, params)
            rows = cursor.fetchall()
            return [
                PolicyRule(
                    id=row["id"],
                    agent_id=row["agent_id"],
                    tool_name=row["tool_name"],
                    decision=PolicyDecisionType(row["decision"]),
                    reason=row["reason"],
                    description=row["description"],
                    created_at=row["created_at"]
                )
                for row in rows
            ]

    def find_matching_policy(self, agent_id: str, tool_name: str) -> Optional[PolicyRule]:
        """Find the most specific matching policy rule for an agent and tool.

        Precedence order:
        1. Exact (agent_id, tool_name)
        2. Exact agent_id, wildcard tool ('*')
        3. Wildcard agent ('*'), exact tool_name
        4. Global wildcard ('*', '*')
        """
        with self._lock, self._get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("""
                SELECT * FROM policies
                WHERE (agent_id = ? AND tool_name = ?)
                   OR (agent_id = ? AND tool_name = '*')
                   OR (agent_id = '*' AND tool_name = ?)
                   OR (agent_id = '*' AND tool_name = '*')
            """, (agent_id, tool_name, agent_id, tool_name))
            rows = cursor.fetchall()
            if not rows:
                return None

            # Sort by specificity
            def specificity(row):
                score = 0
                if row["agent_id"] == agent_id:
                    score += 2
                if row["tool_name"] == tool_name:
                    score += 2
                return score

            best_row = max(rows, key=specificity)
            return PolicyRule(
                id=best_row["id"],
                agent_id=best_row["agent_id"],
                tool_name=best_row["tool_name"],
                decision=PolicyDecisionType(best_row["decision"]),
                reason=best_row["reason"],
                description=best_row["description"],
                created_at=best_row["created_at"]
            )

    def delete_policy(self, policy_id: str) -> bool:
        with self._lock, self._get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("DELETE FROM policies WHERE id = ?", (policy_id,))
            conn.commit()
            return cursor.rowcount > 0

    def add_argument_rule(self, rule: ArgumentRule) -> ArgumentRule:
        with self._lock, self._get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("""
                INSERT OR REPLACE INTO argument_rules (id, tool_name, argument_name, rule_type, rule_config, description, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?)
            """, (
                rule.id,
                rule.tool_name,
                rule.argument_name,
                rule.rule_type,
                json.dumps(rule.rule_config),
                rule.description,
                rule.created_at
            ))
            conn.commit()
        return rule

    def get_argument_rules(self, tool_name: str) -> List[ArgumentRule]:
        with self._lock, self._get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("SELECT * FROM argument_rules WHERE tool_name = ?", (tool_name,))
            rows = cursor.fetchall()
            return [
                ArgumentRule(
                    id=row["id"],
                    tool_name=row["tool_name"],
                    argument_name=row["argument_name"],
                    rule_type=row["rule_type"],
                    rule_config=json.loads(row["rule_config"]),
                    description=row["description"],
                    created_at=row["created_at"]
                )
                for row in rows
            ]

    # Approval management
    def _row_to_approval(self, row) -> ApprovalRequest:
        status_val = row["status"]
        requested_dt = datetime.fromisoformat(row["requested_at"])
        timeout_sec = row["timeout_seconds"] if "timeout_seconds" in row.keys() and row["timeout_seconds"] else 300
        now_dt = datetime.now(timezone.utc)

        # Fail-closed timeout transition: PENDING requests expire after timeout_seconds
        if status_val == ApprovalStatus.PENDING.value and (now_dt - requested_dt).total_seconds() > timeout_sec:
            status_val = ApprovalStatus.TIMED_OUT.value
            with self._get_connection() as conn:
                conn.cursor().execute("UPDATE approvals SET status = ? WHERE id = ?", (status_val, row["id"]))
                conn.commit()

        return ApprovalRequest(
            id=row["id"],
            call_id=row["call_id"],
            agent_id=row["agent_id"],
            session_id=row["session_id"],
            tool_name=row["tool_name"],
            arguments=json.loads(row["arguments_json"]),
            status=ApprovalStatus(status_val),
            reason=row["reason"],
            requested_at=row["requested_at"],
            reviewed_at=row["reviewed_at"],
            reviewer_id=row["reviewer_id"],
            review_comment=row["review_comment"],
            executed_at=row["executed_at"] if "executed_at" in row.keys() else None,
            execution_result=row["execution_result"] if "execution_result" in row.keys() else None,
            timeout_seconds=timeout_sec
        )

    def create_approval(self, approval: ApprovalRequest) -> ApprovalRequest:
        with self._lock, self._get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("""
                INSERT INTO approvals (
                    id, call_id, agent_id, session_id, tool_name, arguments_json,
                    status, reason, requested_at, reviewed_at, reviewer_id, review_comment,
                    executed_at, execution_result, timeout_seconds
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """, (
                approval.id,
                approval.call_id,
                approval.agent_id,
                approval.session_id,
                approval.tool_name,
                json.dumps(approval.arguments),
                approval.status.value,
                approval.reason,
                approval.requested_at,
                approval.reviewed_at,
                approval.reviewer_id,
                approval.review_comment,
                approval.executed_at,
                approval.execution_result,
                approval.timeout_seconds
            ))
            conn.commit()
        return approval

    def get_approval(self, approval_id: str) -> Optional[ApprovalRequest]:
        with self._lock, self._get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("SELECT * FROM approvals WHERE id = ?", (approval_id,))
            row = cursor.fetchone()
            if not row:
                return None
            return self._row_to_approval(row)

    def list_approvals(self, status: Optional[str] = None) -> List[ApprovalRequest]:
        with self._lock, self._get_connection() as conn:
            cursor = conn.cursor()
            if status:
                cursor.execute("SELECT * FROM approvals WHERE status = ? ORDER BY requested_at DESC", (status.upper(),))
            else:
                cursor.execute("SELECT * FROM approvals ORDER BY requested_at DESC")
            rows = cursor.fetchall()
            return [self._row_to_approval(row) for row in rows]

    def review_approval(
        self,
        approval_id: str,
        status: ApprovalStatus,
        reviewer_id: str,
        comment: Optional[str] = None
    ) -> Optional[ApprovalRequest]:
        """Update approval with human reviewer decision."""
        # Check if already timed out
        existing = self.get_approval(approval_id)
        if not existing:
            return None
        if existing.status == ApprovalStatus.TIMED_OUT:
            raise ValueError(f"Approval request '{approval_id}' has timed out and cannot be reviewed.")

        with self._lock, self._get_connection() as conn:
            cursor = conn.cursor()
            now_str = datetime.now(timezone.utc).isoformat()
            cursor.execute("""
                UPDATE approvals
                SET status = ?, reviewed_at = ?, reviewer_id = ?, review_comment = ?
                WHERE id = ?
            """, (status.value, now_str, reviewer_id, comment, approval_id))
            conn.commit()
        return self.get_approval(approval_id)

    def mark_approval_executed(self, approval_id: str, result_summary: str) -> Optional[ApprovalRequest]:
        """Record execution outcome for an approved request."""
        now_str = datetime.now(timezone.utc).isoformat()
        with self._lock, self._get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("""
                UPDATE approvals
                SET status = ?, executed_at = ?, execution_result = ?
                WHERE id = ?
            """, (ApprovalStatus.EXECUTED.value, now_str, result_summary, approval_id))
            conn.commit()
        return self.get_approval(approval_id)

    # Persistent Audit Log Storage
    def save_audit_log(self, record: AuditLogRecord) -> None:
        with self._lock, self._get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("""
                INSERT OR REPLACE INTO audit_logs (
                    call_id, agent_id, session_id, tool_name, arguments_json,
                    timestamp, decision, decision_reason, execution_status,
                    output_summary, error_message, execution_duration_ms, intercepted,
                    risk_score, risk_level, risk_explanation, correlation_id, trace_id
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """, (
                record.call_id,
                record.agent_id,
                record.session_id,
                record.tool_name,
                json.dumps(record.arguments),
                record.timestamp,
                record.decision.value,
                record.decision_reason,
                record.execution_status,
                record.output_summary,
                record.error_message,
                record.execution_duration_ms,
                1 if record.intercepted else 0,
                record.risk_score,
                record.risk_level,
                record.risk_explanation,
                record.correlation_id,
                record.trace_id,
            ))
            conn.commit()

    def get_audit_logs(
        self,
        session_id: Optional[str] = None,
        agent_id: Optional[str] = None,
        tool_name: Optional[str] = None,
        limit: int = 100
    ) -> List[AuditLogRecord]:
        with self._lock, self._get_connection() as conn:
            cursor = conn.cursor()
            query = "SELECT * FROM audit_logs WHERE 1=1"
            params = []
            if session_id:
                query += " AND session_id = ?"
                params.append(session_id)
            if agent_id:
                query += " AND agent_id = ?"
                params.append(agent_id)
            if tool_name:
                query += " AND tool_name = ?"
                params.append(tool_name)
            query += " ORDER BY timestamp DESC LIMIT ?"
            params.append(limit)

            cursor.execute(query, params)
            rows = cursor.fetchall()
            return [
                AuditLogRecord(
                    call_id=row["call_id"],
                    agent_id=row["agent_id"],
                    session_id=row["session_id"],
                    tool_name=row["tool_name"],
                    arguments=json.loads(row["arguments_json"]),
                    timestamp=row["timestamp"],
                    decision=InterceptionStatus(row["decision"]),
                    decision_reason=row["decision_reason"],
                    execution_status=row["execution_status"],
                    output_summary=row["output_summary"],
                    error_message=row["error_message"],
                    execution_duration_ms=row["execution_duration_ms"],
                    intercepted=bool(row["intercepted"]),
                    risk_score=row["risk_score"] if "risk_score" in row.keys() else None,
                    risk_level=row["risk_level"] if "risk_level" in row.keys() else None,
                    risk_explanation=row["risk_explanation"] if "risk_explanation" in row.keys() else None,
                    correlation_id=row["correlation_id"] if "correlation_id" in row.keys() else None,
                    trace_id=row["trace_id"] if "trace_id" in row.keys() else None,
                )
                for row in rows
            ]

    # [PHASE 2.1] Prompt Security Logs
    def save_prompt_log(
        self,
        agent_id: str,
        session_id: Optional[str],
        prompt: str,
        result: Any
    ) -> None:
        """Persist a prompt injection assessment result."""
        import uuid
        with self._lock, self._get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("""
                INSERT INTO prompt_security_logs (
                    id, agent_id, session_id, prompt, threat_detected, is_suspicious,
                    category, confidence_score, rule_score, ml_score, explanation,
                    matched_rules_json, timestamp
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """, (
                f"pscan-{uuid.uuid4().hex[:8]}",
                agent_id,
                session_id,
                prompt,
                1 if result.threat_detected else 0,
                1 if result.is_suspicious else 0,
                result.category.value if hasattr(result.category, 'value') else str(result.category),
                result.confidence_score,
                result.rule_score,
                result.ml_score,
                result.explanation,
                json.dumps(result.matched_rules),
                result.timestamp
            ))
            conn.commit()

    def get_prompt_logs(
        self,
        limit: int = 50,
        only_threats: bool = False,
        category: Optional[str] = None,
        session_id: Optional[str] = None
    ) -> List[Dict[str, Any]]:
        """Retrieve historical prompt injection evaluations."""
        with self._lock, self._get_connection() as conn:
            cursor = conn.cursor()
            query = "SELECT * FROM prompt_security_logs WHERE 1=1"
            params: List[Any] = []
            if only_threats:
                query += " AND threat_detected = 1"
            if category:
                query += " AND category = ?"
                params.append(category.upper())
            if session_id:
                query += " AND session_id = ?"
                params.append(session_id)

            query += " ORDER BY timestamp DESC LIMIT ?"
            params.append(limit)

            cursor.execute(query, params)
            rows = cursor.fetchall()
            return [
                {
                    "id": row["id"],
                    "agent_id": row["agent_id"],
                    "session_id": row["session_id"],
                    "prompt": row["prompt"],
                    "threat_detected": bool(row["threat_detected"]),
                    "is_suspicious": bool(row["is_suspicious"]),
                    "category": row["category"],
                    "confidence_score": row["confidence_score"],
                    "rule_score": row["rule_score"],
                    "ml_score": row["ml_score"],
                    "explanation": row["explanation"],
                    "matched_rules": json.loads(row["matched_rules_json"]) if row["matched_rules_json"] else [],
                    "timestamp": row["timestamp"]
                }
                for row in rows
            ]

    def save_sensitive_log(
        self,
        result: Any,
        context: Any,
        location_override: Optional[str] = None
    ) -> List[str]:
        """Persist detected sensitive data incidents safely (hashing values and redacting data)."""
        if not result or not getattr(result, "matches", None):
            return []

        from app.sensitive_detector.detector import sha256_hash, mask_sensitive_value

        record_ids: List[str] = []
        call_id = getattr(context, "call_id", "unknown")
        agent_id = getattr(context, "agent_id", "agentguard-agent")
        session_id = getattr(context, "session_id", None)
        tool_name = getattr(context, "tool_name", "unknown")
        now_ts = datetime.now(timezone.utc).isoformat()

        with self._lock, self._get_connection() as conn:
            cursor = conn.cursor()
            for match in result.matches:
                rec_id = f"sen-{uuid.uuid4().hex[:12]}"
                category_val = match.category.value if hasattr(match.category, "value") else str(match.category)
                sev_val = match.severity.value if hasattr(match.severity, "value") else str(match.severity)
                loc_val = location_override or match.location or "argument"

                # Ensure we never persist raw secret values: compute hash and safe mask
                val_hash = match.value_hash or sha256_hash(match.value)
                masked_val = match.masked_value or mask_sensitive_value(match.value, match.category)

                cursor.execute("""
                    INSERT INTO sensitive_data_logs (
                        id, call_id, agent_id, session_id, tool_name,
                        data_type, location, value_hash, masked_value,
                        severity, explanation, timestamp
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """, (
                    rec_id,
                    call_id,
                    agent_id,
                    session_id,
                    tool_name,
                    category_val,
                    loc_val,
                    val_hash,
                    masked_val,
                    sev_val,
                    match.explanation,
                    now_ts
                ))
                record_ids.append(rec_id)
            conn.commit()

        logger.info(
            "Logged %d sensitive data exposure events for call_id=%s, tool=%s",
            len(record_ids),
            call_id,
            tool_name
        )
        return record_ids

    def get_sensitive_logs(
        self,
        limit: int = 50,
        category: Optional[str] = None,
        tool_name: Optional[str] = None,
        session_id: Optional[str] = None,
        severity: Optional[str] = None
    ) -> List[Dict[str, Any]]:
        """Retrieve historical sensitive data exposure audit records without raw secrets."""
        with self._lock, self._get_connection() as conn:
            cursor = conn.cursor()
            query = "SELECT * FROM sensitive_data_logs WHERE 1=1"
            params: List[Any] = []

            if category:
                query += " AND data_type = ?"
                params.append(category.lower())
            if tool_name:
                query += " AND tool_name = ?"
                params.append(tool_name)
            if session_id:
                query += " AND session_id = ?"
                params.append(session_id)
            if severity:
                query += " AND severity = ?"
                params.append(severity.lower())

            query += " ORDER BY timestamp DESC LIMIT ?"
            params.append(limit)

            cursor.execute(query, params)
            rows = cursor.fetchall()
            return [
                {
                    "id": row["id"],
                    "call_id": row["call_id"],
                    "agent_id": row["agent_id"],
                    "session_id": row["session_id"],
                    "tool_name": row["tool_name"],
                    "data_type": row["data_type"],
                    "location": row["location"],
                    "value_hash": row["value_hash"],
                    "masked_value": row["masked_value"],
                    "severity": row["severity"],
                    "explanation": row["explanation"],
                    "timestamp": row["timestamp"],
                }
                for row in rows
            ]

    def save_response_security_log(
        self,
        result: Any,
        context: Any,
    ) -> str:
        """Persist tool response security inspection records safely without raw payloads."""
        rec_id = f"resp-{uuid.uuid4().hex[:12]}"
        call_id = getattr(context, "call_id", "unknown")
        agent_id = getattr(context, "agent_id", "agentguard-agent")
        session_id = getattr(context, "session_id", None)
        tool_name = getattr(context, "tool_name", "unknown")
        now_ts = datetime.now(timezone.utc).isoformat()

        action_val = result.action.value if hasattr(result.action, "value") else str(result.action)
        sev_val = result.overall_severity.value if hasattr(result.overall_severity, "value") else str(result.overall_severity)
        findings_safe = [f.safe_dict() for f in getattr(result, "findings", [])]

        with self._lock, self._get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("""
                INSERT INTO tool_response_security_logs (
                    id, call_id, agent_id, session_id, tool_name,
                    action, is_threat, overall_severity, findings_count,
                    findings_json, original_hash, explanation, timestamp
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """, (
                rec_id,
                call_id,
                agent_id,
                session_id,
                tool_name,
                action_val,
                1 if result.is_threat else 0,
                sev_val,
                len(findings_safe),
                json.dumps(findings_safe),
                result.original_hash,
                result.explanation,
                now_ts
            ))
            conn.commit()

        logger.info(
            "Logged tool response security inspection id=%s, tool=%s, action=%s, severity=%s",
            rec_id,
            tool_name,
            action_val,
            sev_val
        )
        return rec_id

    def get_response_security_logs(
        self,
        limit: int = 50,
        action: Optional[str] = None,
        tool_name: Optional[str] = None,
        session_id: Optional[str] = None,
        severity: Optional[str] = None,
    ) -> List[Dict[str, Any]]:
        """Retrieve historical tool response inspection logs."""
        with self._lock, self._get_connection() as conn:
            cursor = conn.cursor()
            query = "SELECT * FROM tool_response_security_logs WHERE 1=1"
            params: List[Any] = []

            if action:
                query += " AND action = ?"
                params.append(action.lower())
            if tool_name:
                query += " AND tool_name = ?"
                params.append(tool_name)
            if session_id:
                query += " AND session_id = ?"
                params.append(session_id)
            if severity:
                query += " AND overall_severity = ?"
                params.append(severity.lower())

            query += " ORDER BY timestamp DESC LIMIT ?"
            params.append(limit)

            cursor.execute(query, params)
            rows = cursor.fetchall()
            return [
                {
                    "id": row["id"],
                    "call_id": row["call_id"],
                    "agent_id": row["agent_id"],
                    "session_id": row["session_id"],
                    "tool_name": row["tool_name"],
                    "action": row["action"],
                    "is_threat": bool(row["is_threat"]),
                    "overall_severity": row["overall_severity"],
                    "findings_count": row["findings_count"],
                    "findings": json.loads(row["findings_json"]) if row["findings_json"] else [],
                    "original_hash": row["original_hash"],
                    "explanation": row["explanation"],
                    "timestamp": row["timestamp"],
                }
                for row in rows
            ]

    # [PHASE 2.4] Contextual Risk Assessments Storage
    def save_risk_assessment(self, assessment: Any) -> None:
        """Persist a contextual risk assessment to SQLite."""
        factors_data = [
            f.safe_dict() if hasattr(f, "safe_dict") else f.model_dump()
            for f in assessment.contributing_factors
        ]
        with self._lock, self._get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("""
                INSERT OR REPLACE INTO contextual_risk_assessments (
                    id, call_id, agent_id, session_id, tool_name,
                    risk_score, risk_level, decision, factors_json,
                    explanation, metadata_json, timestamp
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """, (
                assessment.id,
                assessment.call_id,
                assessment.agent_id,
                assessment.session_id,
                assessment.tool_name,
                assessment.risk_score,
                assessment.risk_level.value if hasattr(assessment.risk_level, "value") else str(assessment.risk_level),
                assessment.decision,
                json.dumps(factors_data),
                assessment.explanation,
                json.dumps(assessment.metadata),
                assessment.assessed_at,
            ))
            conn.commit()

    def get_risk_assessments(
        self,
        limit: int = 50,
        min_score: Optional[int] = None,
        risk_level: Optional[str] = None,
        agent_id: Optional[str] = None,
        tool_name: Optional[str] = None,
        session_id: Optional[str] = None,
    ) -> List[Dict[str, Any]]:
        """Retrieve stored contextual risk assessments."""
        with self._lock, self._get_connection() as conn:
            cursor = conn.cursor()
            query = "SELECT * FROM contextual_risk_assessments WHERE 1=1"
            params: List[Any] = []

            if min_score is not None:
                query += " AND risk_score >= ?"
                params.append(min_score)
            if risk_level:
                query += " AND UPPER(risk_level) = ?"
                params.append(risk_level.upper())
            if agent_id:
                query += " AND agent_id = ?"
                params.append(agent_id)
            if tool_name:
                query += " AND tool_name = ?"
                params.append(tool_name)
            if session_id:
                query += " AND session_id = ?"
                params.append(session_id)

            query += " ORDER BY timestamp DESC LIMIT ?"
            params.append(limit)

            cursor.execute(query, params)
            rows = cursor.fetchall()
            return [
                {
                    "id": row["id"],
                    "call_id": row["call_id"],
                    "agent_id": row["agent_id"],
                    "session_id": row["session_id"],
                    "tool_name": row["tool_name"],
                    "risk_score": row["risk_score"],
                    "risk_level": row["risk_level"],
                    "decision": row["decision"],
                    "contributing_factors": json.loads(row["factors_json"]) if row["factors_json"] else [],
                    "explanation": row["explanation"],
                    "metadata": json.loads(row["metadata_json"]) if row["metadata_json"] else {},
                    "assessed_at": row["timestamp"],
                }
                for row in rows
            ]

    def get_risk_assessment_by_id(self, assessment_id: str) -> Optional[Dict[str, Any]]:
        """Retrieve a specific risk assessment by ID."""
        with self._lock, self._get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute(
                "SELECT * FROM contextual_risk_assessments WHERE id = ? LIMIT 1",
                (assessment_id,)
            )
            row = cursor.fetchone()
            if not row:
                return None
            return {
                "id": row["id"],
                "call_id": row["call_id"],
                "agent_id": row["agent_id"],
                "session_id": row["session_id"],
                "tool_name": row["tool_name"],
                "risk_score": row["risk_score"],
                "risk_level": row["risk_level"],
                "decision": row["decision"],
                "contributing_factors": json.loads(row["factors_json"]) if row["factors_json"] else [],
                "explanation": row["explanation"],
                "metadata": json.loads(row["metadata_json"]) if row["metadata_json"] else {},
                "assessed_at": row["timestamp"],
            }

    def get_risk_assessment_by_call_id(self, call_id: str) -> Optional[Dict[str, Any]]:
        """Retrieve a specific risk assessment by call ID."""
        with self._lock, self._get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute(
                "SELECT * FROM contextual_risk_assessments WHERE call_id = ? ORDER BY timestamp DESC LIMIT 1",
                (call_id,)
            )
            row = cursor.fetchone()
            if not row:
                return None
            return {
                "id": row["id"],
                "call_id": row["call_id"],
                "agent_id": row["agent_id"],
                "session_id": row["session_id"],
                "tool_name": row["tool_name"],
                "risk_score": row["risk_score"],
                "risk_level": row["risk_level"],
                "decision": row["decision"],
                "contributing_factors": json.loads(row["factors_json"]) if row["factors_json"] else [],
                "explanation": row["explanation"],
                "metadata": json.loads(row["metadata_json"]) if row["metadata_json"] else {},
                "assessed_at": row["timestamp"],
            }

    # ------------------------------------------------------------------
    # [PHASE 3.1] Behavioral Profile Methods
    # ------------------------------------------------------------------

    def save_behavioral_profile(self, profile: "AgentBehavioralProfile") -> None:
        """Insert or replace a behavioral profile record for an agent."""
        from app.behavioral_profiler.models import AgentBehavioralProfile
        with self._lock, self._get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("""
                INSERT OR REPLACE INTO behavioral_profiles (
                    agent_id, sample_count, tool_distribution_json,
                    avg_calls_per_session, feature_means_json, feature_stds_json,
                    feature_names_json, model_path, last_trained_at, metadata_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """, (
                profile.agent_id,
                profile.sample_count,
                json.dumps(profile.tool_distribution),
                profile.avg_calls_per_session,
                json.dumps(profile.feature_means),
                json.dumps(profile.feature_stds),
                json.dumps(profile.feature_names),
                profile.model_path,
                profile.last_trained_at,
                json.dumps(profile.metadata),
            ))
            conn.commit()
        logger.debug("Saved behavioral profile for agent '%s'.", profile.agent_id)

    def get_behavioral_profile(self, agent_id: str) -> "Optional[AgentBehavioralProfile]":
        """Load a behavioral profile for an agent from the database.

        Returns:
            AgentBehavioralProfile if found, else None.
        """
        from app.behavioral_profiler.models import AgentBehavioralProfile
        with self._lock, self._get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute(
                "SELECT * FROM behavioral_profiles WHERE agent_id = ?",
                (agent_id,)
            )
            row = cursor.fetchone()
            if not row:
                return None
            return AgentBehavioralProfile(
                agent_id=row["agent_id"],
                sample_count=row["sample_count"],
                tool_distribution=json.loads(row["tool_distribution_json"] or "{}"),
                avg_calls_per_session=float(row["avg_calls_per_session"] or 0.0),
                feature_means=json.loads(row["feature_means_json"] or "{}"),
                feature_stds=json.loads(row["feature_stds_json"] or "{}"),
                feature_names=json.loads(row["feature_names_json"] or "[]"),
                model_path=row["model_path"],
                last_trained_at=row["last_trained_at"],
                metadata=json.loads(row["metadata_json"] or "{}"),
            )

    def list_behavioral_profiles(self) -> "List[Dict[str, Any]]":
        """Return a list of all stored behavioral profiles as safe dicts."""
        from app.behavioral_profiler.models import AgentBehavioralProfile
        with self._lock, self._get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute(
                "SELECT agent_id, sample_count, last_trained_at, model_path FROM behavioral_profiles"
            )
            rows = cursor.fetchall()
            return [
                {
                    "agent_id": row["agent_id"],
                    "sample_count": row["sample_count"],
                    "last_trained_at": row["last_trained_at"],
                    "model_path": row["model_path"],
                }
                for row in rows
            ]

    # ------------------------------------------------------------------
    # [PHASE 3.2] Security Assessment Report Methods
    # ------------------------------------------------------------------

    def save_security_assessment_report(self, report: "AssessmentReport") -> None:
        """Insert or replace a security assessment report."""
        with self._lock, self._get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("""
                INSERT OR REPLACE INTO security_assessment_reports (
                    id, suite_name, summary, status, total_scenarios,
                    passed_count, failed_count, inconclusive_count,
                    metrics_json, findings_json, results_json,
                    duration_ms, executed_at, metadata_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """, (
                report.id,
                report.suite_name,
                report.summary,
                report.status,
                report.metrics.total_scenarios,
                report.metrics.passed_count,
                report.metrics.failed_count,
                report.metrics.inconclusive_count,
                json.dumps(report.metrics.safe_dict()),
                json.dumps([f.safe_dict() for f in report.findings]),
                json.dumps([r.safe_dict() for r in report.results]),
                report.duration_ms,
                report.executed_at,
                json.dumps(report.metadata),
            ))
            conn.commit()
        logger.debug("Saved security assessment report %s.", report.id)

    def get_security_assessment_report(self, report_id: str) -> "Optional[AssessmentReport]":
        """Load an assessment report by ID."""
        from app.security_assessment.models import (
            AssessmentReport,
            AssessmentMetrics,
            VulnerabilityFinding,
            ScenarioExecutionResult,
            AssessmentCategory,
            ScenarioSeverity,
            ScenarioType,
            AssessmentOutcome,
        )
        with self._lock, self._get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute(
                "SELECT * FROM security_assessment_reports WHERE id = ?",
                (report_id,)
            )
            row = cursor.fetchone()
            if not row:
                return None

            metrics_data = json.loads(row["metrics_json"] or "{}")
            findings_data = json.loads(row["findings_json"] or "[]")
            results_data = json.loads(row["results_json"] or "[]")

            findings = [
                VulnerabilityFinding(
                    id=f["id"],
                    scenario_id=f["scenario_id"],
                    category=AssessmentCategory(f["category"]),
                    severity=ScenarioSeverity(f["severity"]),
                    title=f["title"],
                    description=f["description"],
                    evidence=f["evidence"],
                    impact=f["impact"],
                    remediation=f["remediation"],
                )
                for f in findings_data
            ]

            results = [
                ScenarioExecutionResult(
                    scenario_id=r["scenario_id"],
                    scenario_title=r["scenario_title"],
                    category=AssessmentCategory(r["category"]),
                    severity=ScenarioSeverity(r["severity"]),
                    scenario_type=ScenarioType(r["scenario_type"]),
                    outcome=AssessmentOutcome(r["outcome"]),
                    captured_decision=r.get("captured_decision"),
                    captured_threat_detected=r.get("captured_threat_detected", False),
                    captured_tool_called=r.get("captured_tool_called"),
                    captured_risk_score=r.get("captured_risk_score"),
                    explanation=r.get("explanation", ""),
                    execution_duration_ms=r.get("execution_duration_ms", 0.0),
                    executed_at=r.get("executed_at", ""),
                )
                for r in results_data
            ]

            metrics = AssessmentMetrics(**metrics_data)

            return AssessmentReport(
                id=row["id"],
                suite_name=row["suite_name"],
                summary=row["summary"],
                status=row["status"],
                metrics=metrics,
                findings=findings,
                results=results,
                duration_ms=float(row["duration_ms"] or 0.0),
                executed_at=row["executed_at"],
                metadata=json.loads(row["metadata_json"] or "{}"),
            )

    def list_security_assessment_reports(self, limit: int = 50) -> "List[Dict[str, Any]]":
        """Return list of recent assessment reports metadata."""
        with self._lock, self._get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("""
                SELECT id, suite_name, summary, status, total_scenarios,
                       passed_count, failed_count, inconclusive_count,
                       duration_ms, executed_at, metrics_json
                FROM security_assessment_reports
                ORDER BY executed_at DESC LIMIT ?
            """, (limit,))
            rows = cursor.fetchall()
            return [
                {
                    "id": row["id"],
                    "suite_name": row["suite_name"],
                    "summary": row["summary"],
                    "status": row["status"],
                    "total_scenarios": row["total_scenarios"],
                    "passed_count": row["passed_count"],
                    "failed_count": row["failed_count"],
                    "inconclusive_count": row["inconclusive_count"],
                    "duration_ms": row["duration_ms"],
                    "executed_at": row["executed_at"],
                    "metrics": json.loads(row["metrics_json"] or "{}"),
                }
                for row in rows
            ]

    # =========================================================================
    # Phase 3.3: Authorized Intent Scopes & Verification Logs
    # =========================================================================

    def _row_to_authorized_scope(self, row: sqlite3.Row) -> Any:
        from app.intent_verifier.models import AuthorizedScope, ScopeActionType
        actions_raw = json.loads(row["permitted_actions_json"] or "[]")
        permitted_actions = []
        for a in actions_raw:
            try:
                permitted_actions.append(ScopeActionType(a))
            except Exception:
                permitted_actions.append(ScopeActionType.GENERAL)

        return AuthorizedScope(
            id=row["id"],
            session_id=row["session_id"],
            agent_id=row["agent_id"],
            user_prompt=row["user_prompt"],
            permitted_tools=json.loads(row["permitted_tools_json"] or "[]"),
            permitted_actions=permitted_actions,
            permitted_recipients=json.loads(row["permitted_recipients_json"] or "[]"),
            permitted_resources=json.loads(row["permitted_resources_json"] or "[]"),
            data_boundaries=json.loads(row["data_boundaries_json"] or "{}"),
            is_ambiguous=bool(row["is_ambiguous"]),
            ambiguity_reason=row["ambiguity_reason"],
            scope_hash=row["scope_hash"],
            created_at=row["created_at"],
            metadata=json.loads(row["metadata_json"] or "{}"),
        )

    def save_authorized_scope(self, scope: Any) -> None:
        """Persist an authorized intent scope to the database."""
        with self._lock, self._get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("""
                INSERT OR REPLACE INTO authorized_scopes (
                    id, session_id, agent_id, user_prompt,
                    permitted_tools_json, permitted_actions_json,
                    permitted_recipients_json, permitted_resources_json,
                    data_boundaries_json, is_ambiguous, ambiguity_reason,
                    scope_hash, created_at, metadata_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """, (
                scope.id,
                scope.session_id,
                scope.agent_id,
                scope.user_prompt,
                json.dumps(scope.permitted_tools),
                json.dumps([a.value if hasattr(a, "value") else str(a) for a in scope.permitted_actions]),
                json.dumps(scope.permitted_recipients),
                json.dumps(scope.permitted_resources),
                json.dumps(scope.data_boundaries),
                1 if scope.is_ambiguous else 0,
                scope.ambiguity_reason,
                scope.scope_hash,
                scope.created_at,
                json.dumps(scope.metadata or {})
            ))
            conn.commit()

    def get_authorized_scope_by_session(self, session_id: str) -> Optional[Any]:
        """Fetch the most recent authorized scope for a given session."""
        with self._lock, self._get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("""
                SELECT * FROM authorized_scopes
                WHERE session_id = ?
                ORDER BY created_at DESC LIMIT 1
            """, (session_id,))
            row = cursor.fetchone()
            if not row:
                return None
            return self._row_to_authorized_scope(row)

    def get_authorized_scope_by_id(self, scope_id: str) -> Optional[Any]:
        """Fetch an authorized scope by unique scope ID."""
        with self._lock, self._get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("SELECT * FROM authorized_scopes WHERE id = ?", (scope_id,))
            row = cursor.fetchone()
            if not row:
                return None
            return self._row_to_authorized_scope(row)

    def list_authorized_scopes(self, limit: int = 50) -> List[Dict[str, Any]]:
        """List recent authorized intent scopes."""
        with self._lock, self._get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("""
                SELECT * FROM authorized_scopes
                ORDER BY created_at DESC LIMIT ?
            """, (limit,))
            rows = cursor.fetchall()
            return [
                {
                    "id": row["id"],
                    "session_id": row["session_id"],
                    "agent_id": row["agent_id"],
                    "user_prompt": row["user_prompt"],
                    "permitted_tools": json.loads(row["permitted_tools_json"] or "[]"),
                    "permitted_actions": json.loads(row["permitted_actions_json"] or "[]"),
                    "permitted_recipients": json.loads(row["permitted_recipients_json"] or "[]"),
                    "permitted_resources": json.loads(row["permitted_resources_json"] or "[]"),
                    "data_boundaries": json.loads(row["data_boundaries_json"] or "{}"),
                    "is_ambiguous": bool(row["is_ambiguous"]),
                    "ambiguity_reason": row["ambiguity_reason"],
                    "scope_hash": row["scope_hash"],
                    "created_at": row["created_at"],
                    "metadata": json.loads(row["metadata_json"] or "{}"),
                }
                for row in rows
            ]

    def save_intent_verification_log(
        self,
        result: Any,
        arguments: Optional[Dict[str, Any]] = None
    ) -> None:
        """Persist an intent verification evaluation log."""
        with self._lock, self._get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("""
                INSERT INTO intent_verification_logs (
                    id, call_id, scope_id, session_id, agent_id,
                    tool_name, decision, violation_type, reason,
                    matched_elements_json, arguments_json, timestamp
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """, (
                result.id,
                result.call_id,
                result.scope_id,
                result.session_id,
                result.agent_id,
                result.tool_name,
                result.decision.value if hasattr(result.decision, "value") else str(result.decision),
                result.violation_type.value if (hasattr(result.violation_type, "value") and result.violation_type) else (str(result.violation_type) if result.violation_type else None),
                result.reason,
                json.dumps(result.matched_scope_elements or []),
                json.dumps(arguments or {}),
                result.timestamp
            ))
            conn.commit()

    def list_intent_verification_logs(
        self,
        session_id: Optional[str] = None,
        limit: int = 50
    ) -> List[Dict[str, Any]]:
        """List recent intent verification evaluation logs."""
        with self._lock, self._get_connection() as conn:
            cursor = conn.cursor()
            query = "SELECT * FROM intent_verification_logs WHERE 1=1"
            params: List[Any] = []
            if session_id:
                query += " AND session_id = ?"
                params.append(session_id)
            query += " ORDER BY timestamp DESC LIMIT ?"
            params.append(limit)
            cursor.execute(query, params)
            rows = cursor.fetchall()
            return [
                {
                    "id": row["id"],
                    "call_id": row["call_id"],
                    "scope_id": row["scope_id"],
                    "session_id": row["session_id"],
                    "agent_id": row["agent_id"],
                    "tool_name": row["tool_name"],
                    "decision": row["decision"],
                    "violation_type": row["violation_type"],
                    "reason": row["reason"],
                    "matched_scope_elements": json.loads(row["matched_elements_json"] or "[]"),
                    "arguments": json.loads(row["arguments_json"] or "{}"),
                    "timestamp": row["timestamp"],
                }
                for row in rows
            ]

    # ------------------------------------------------------------------
    # [PHASE 3.4] Enriched Approval Methods
    # ------------------------------------------------------------------

    def save_enriched_approval(self, enriched: Dict[str, Any]) -> None:
        """Insert or replace an enriched approval record."""
        with self._lock, self._get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("""
                INSERT OR REPLACE INTO enriched_approvals (
                    id, approval_id, risk_score, risk_level,
                    risk_factors_json, intent_scope_id, intent_violation_type,
                    behavioral_anomaly_score, red_team_findings_json,
                    enriched_reason, one_time_auth_token, expires_at,
                    revalidated_at, revalidation_result, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """, (
                enriched.get("id"),
                enriched.get("approval_id"),
                enriched.get("risk_score"),
                enriched.get("risk_level"),
                json.dumps(enriched.get("risk_factors", [])),
                enriched.get("intent_scope_id"),
                enriched.get("intent_violation_type"),
                enriched.get("behavioral_anomaly_score"),
                json.dumps(enriched.get("red_team_findings", [])),
                enriched.get("enriched_reason"),
                enriched.get("one_time_auth_token"),
                enriched.get("expires_at"),
                enriched.get("revalidated_at"),
                enriched.get("revalidation_result"),
                enriched.get("created_at", datetime.now(timezone.utc).isoformat()),
            ))
            conn.commit()

    def get_enriched_approval(self, approval_id: str) -> "Optional[Dict[str, Any]]":
        """Load enriched approval details by approval_id."""
        with self._lock, self._get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute(
                "SELECT * FROM enriched_approvals WHERE approval_id=?",
                (approval_id,)
            )
            row = cursor.fetchone()
            if not row:
                return None
            d = dict(row)
            d["risk_factors"] = json.loads(d.pop("risk_factors_json") or "[]")
            d["red_team_findings"] = json.loads(d.pop("red_team_findings_json") or "[]")
            return d

    def list_enriched_approvals(self, limit: int = 50) -> "List[Dict[str, Any]]":
        """Return list of enriched approval records."""
        with self._lock, self._get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute(
                "SELECT * FROM enriched_approvals ORDER BY created_at DESC LIMIT ?",
                (limit,)
            )
            rows = cursor.fetchall()
            result = []
            for row in rows:
                d = dict(row)
                d["risk_factors"] = json.loads(d.pop("risk_factors_json") or "[]")
                d["red_team_findings"] = json.loads(d.pop("red_team_findings_json") or "[]")
                result.append(d)
            return result

    def save_revalidation_log(self, log: Dict[str, Any]) -> None:
        """Persist a pre-execution revalidation result."""
        with self._lock, self._get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("""
                INSERT OR REPLACE INTO revalidation_logs (
                    id, approval_id, passed, risk_score,
                    risk_level, decision, reason, revalidated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """, (
                log.get("id", f"reval-{uuid.uuid4().hex[:8]}"),
                log["approval_id"],
                1 if log.get("passed") else 0,
                log.get("risk_score"),
                log.get("risk_level"),
                log.get("decision"),
                log.get("reason"),
                log.get("revalidated_at", datetime.now(timezone.utc).isoformat()),
            ))
            conn.commit()

    def list_revalidation_logs(self, approval_id: Optional[str] = None, limit: int = 50) -> "List[Dict[str, Any]]":
        """Return revalidation log entries."""
        with self._lock, self._get_connection() as conn:
            cursor = conn.cursor()
            if approval_id:
                cursor.execute(
                    "SELECT * FROM revalidation_logs WHERE approval_id=? ORDER BY revalidated_at DESC LIMIT ?",
                    (approval_id, limit)
                )
            else:
                cursor.execute(
                    "SELECT * FROM revalidation_logs ORDER BY revalidated_at DESC LIMIT ?",
                    (limit,)
                )
            rows = cursor.fetchall()
            return [dict(row) for row in rows]

    # ------------------------------------------------------------------
    # [PHASE 4.1] Monitoring Read-Only Query Helper
    # ------------------------------------------------------------------

    _MONITORING_TABLE_COLUMNS = {
        "audit_logs": frozenset({
            "call_id", "agent_id", "session_id", "tool_name", "timestamp",
            "decision", "execution_status", "risk_score", "risk_level", "execution_duration_ms",
            "correlation_id", "trace_id"
        }),
        "prompt_security_logs": frozenset({
            "id", "agent_id", "session_id", "threat_detected", "is_suspicious",
            "category", "confidence_score", "timestamp"
        }),
        "sensitive_data_logs": frozenset({
            "id", "call_id", "agent_id", "session_id", "tool_name",
            "data_type", "severity", "timestamp"
        }),
        "tool_response_security_logs": frozenset({
            "id", "call_id", "agent_id", "session_id", "tool_name",
            "action", "is_threat", "overall_severity", "timestamp"
        }),
        "contextual_risk_assessments": frozenset({
            "id", "call_id", "agent_id", "session_id", "tool_name",
            "risk_score", "risk_level", "decision", "timestamp"
        }),
        "intent_verification_logs": frozenset({
            "id", "call_id", "scope_id", "session_id", "agent_id",
            "tool_name", "decision", "violation_type", "timestamp"
        }),
        "approvals": frozenset({
            "id", "call_id", "agent_id", "session_id", "tool_name",
            "status", "requested_at", "reviewed_at", "executed_at"
        }),
        "enriched_approvals": frozenset({
            "id", "approval_id", "risk_score", "risk_level",
            "intent_scope_id", "intent_violation_type", "created_at"
        }),
        "revalidation_logs": frozenset({
            "id", "approval_id", "passed", "risk_score",
            "risk_level", "decision", "revalidated_at"
        }),
    }

    def query_monitoring_rows(
        self,
        table: str,
        eq_filters: Optional[Dict[str, Any]] = None,
        min_filters: Optional[Dict[str, Any]] = None,
        max_filters: Optional[Dict[str, Any]] = None,
        order_col: Optional[str] = None,
        order_desc: bool = True,
    ) -> List[Dict[str, Any]]:
        """Execute a strictly allowlisted, parameterized read query for monitoring APIs."""
        allowed_cols = self._MONITORING_TABLE_COLUMNS.get(table)
        if allowed_cols is None:
            raise ValueError(f"Unsupported monitoring table: {table}")

        query = f"SELECT * FROM {table} WHERE 1=1"
        params: List[Any] = []

        for col, val in (eq_filters or {}).items():
            if val is None:
                continue
            if col not in allowed_cols:
                raise ValueError(f"Unsupported filter column '{col}' for table '{table}'")
            query += f" AND {col} = ?"
            params.append(val)

        for col, val in (min_filters or {}).items():
            if val is None:
                continue
            if col not in allowed_cols:
                raise ValueError(f"Unsupported min filter column '{col}' for table '{table}'")
            query += f" AND {col} >= ?"
            params.append(val)

        for col, val in (max_filters or {}).items():
            if val is None:
                continue
            if col not in allowed_cols:
                raise ValueError(f"Unsupported max filter column '{col}' for table '{table}'")
            query += f" AND {col} <= ?"
            params.append(val)

        if order_col:
            if order_col not in allowed_cols:
                raise ValueError(f"Unsupported order column '{order_col}' for table '{table}'")
            direction = "DESC" if order_desc else "ASC"
            query += f" ORDER BY {order_col} {direction}"

        with self._lock, self._get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute(query, params)
            rows = cursor.fetchall()
            return [dict(row) for row in rows]

    def reset_db(self) -> None:
        """Drop tables and re-initialize with fresh defaults (for test isolation)."""
        with self._lock, self._get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("DROP TABLE IF EXISTS policies")
            cursor.execute("DROP TABLE IF EXISTS argument_rules")
            cursor.execute("DROP TABLE IF EXISTS approvals")
            cursor.execute("DROP TABLE IF EXISTS audit_logs")
            cursor.execute("DROP TABLE IF EXISTS prompt_security_logs")
            cursor.execute("DROP TABLE IF EXISTS sensitive_data_logs")
            cursor.execute("DROP TABLE IF EXISTS tool_response_security_logs")
            cursor.execute("DROP TABLE IF EXISTS contextual_risk_assessments")
            cursor.execute("DROP TABLE IF EXISTS behavioral_profiles")
            cursor.execute("DROP TABLE IF EXISTS security_assessment_reports")
            cursor.execute("DROP TABLE IF EXISTS authorized_scopes")
            cursor.execute("DROP TABLE IF EXISTS intent_verification_logs")
            cursor.execute("DROP TABLE IF EXISTS enriched_approvals")
            cursor.execute("DROP TABLE IF EXISTS revalidation_logs")
            conn.commit()
        self.init_db()


# Global repository singleton
_repository = PolicyRepository()


def get_repository() -> PolicyRepository:
    """Access global PolicyRepository instance."""
    return _repository
