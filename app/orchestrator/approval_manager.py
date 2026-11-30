"""Enriched Approval Manager for AgentGuard Phase 3.4.

Extends the existing approval workflow with risk factors, intent scope,
behavioral context, red-team findings, one-time tokens, and
pre-execution revalidation.
"""

import uuid
import logging
import secrets
from datetime import datetime, timezone, timedelta
from typing import Optional, Dict, Any, List

from app.policy.models import ApprovalRequest, ApprovalStatus
from app.interceptor.models import ToolCallContext

logger = logging.getLogger("agentguard.orchestrator.approval_manager")


class EnrichedApprovalManager:
    """Manages enriched approval records with extended security context."""

    def create_enriched_approval(
        self,
        approval: ApprovalRequest,
        risk_assessment: Optional[Any] = None,
        intent_result: Optional[Any] = None,
        behavioral_result: Optional[Any] = None,
        red_team_findings: Optional[List[Dict[str, Any]]] = None,
    ) -> Dict[str, Any]:
        """Create an enriched approval record augmenting the base ApprovalRequest.

        Args:
            approval: Base approval request (already created by interceptor).
            risk_assessment: RiskAssessment from Phase 2.4.
            intent_result: IntentVerificationResult from Phase 3.3.
            behavioral_result: BehavioralAnomalyResult from Phase 3.1.
            red_team_findings: Latest red-team assessment findings for the agent.

        Returns:
            Enriched approval dict with extended security context.
        """
        from app.config import settings

        # Build enriched reason
        reasons = [approval.reason]
        if risk_assessment:
            reasons.append(
                f"Risk score: {risk_assessment.risk_score}/100 ({risk_assessment.risk_level.value})"
            )
        if intent_result and hasattr(intent_result, "decision"):
            from app.intent_verifier.models import ScopeDecision
            if intent_result.decision != ScopeDecision.ALLOW:
                reasons.append(f"Intent concern: {intent_result.reason}")
        if behavioral_result and behavioral_result.is_anomaly:
            reasons.append(
                f"Behavioral anomaly ({behavioral_result.severity.value}): {behavioral_result.explanation}"
            )

        enriched_reason = " | ".join(reasons)

        # Risk factors list
        risk_factors = []
        if risk_assessment and risk_assessment.contributing_factors:
            risk_factors = [
                {
                    "title": f.title,
                    "score_delta": f.score_delta,
                    "description": f.description,
                    "severity": f.severity,
                }
                for f in risk_assessment.contributing_factors[:5]
            ]

        # Expiry
        expiry_seconds = getattr(settings, "approval_expiry_seconds", 300)
        expires_at = (
            datetime.now(timezone.utc) + timedelta(seconds=expiry_seconds)
        ).isoformat()

        enriched = {
            "id": f"enr-{uuid.uuid4().hex[:8]}",
            "approval_id": approval.id,
            "risk_score": risk_assessment.risk_score if risk_assessment else None,
            "risk_level": risk_assessment.risk_level.value if risk_assessment else None,
            "risk_factors": risk_factors,
            "intent_scope_id": intent_result.scope_id if intent_result else None,
            "intent_violation_type": (
                intent_result.violation_type.value
                if intent_result and intent_result.violation_type else None
            ),
            "behavioral_anomaly_score": (
                behavioral_result.normalized_score if behavioral_result else None
            ),
            "red_team_findings": red_team_findings or [],
            "enriched_reason": enriched_reason,
            "one_time_auth_token": secrets.token_urlsafe(32),
            "expires_at": expires_at,
            "revalidated_at": None,
            "revalidation_result": None,
            "created_at": datetime.now(timezone.utc).isoformat(),
        }

        # Persist
        try:
            from app.policy.repository import get_repository
            get_repository().save_enriched_approval(enriched)
        except Exception as exc:
            logger.warning("Failed to persist enriched approval: %s", exc)

        logger.info(
            "Created enriched approval %s for approval=%s | risk=%s | expires=%s",
            enriched["id"], approval.id, enriched["risk_score"], expires_at,
        )
        return enriched

    def get_enriched_approval(self, approval_id: str) -> Optional[Dict[str, Any]]:
        """Retrieve enriched approval details by approval_id."""
        try:
            from app.policy.repository import get_repository
            return get_repository().get_enriched_approval(approval_id)
        except Exception as exc:
            logger.warning("Failed to load enriched approval: %s", exc)
            return None

    def list_enriched_approvals(self, limit: int = 50) -> List[Dict[str, Any]]:
        """Return list of enriched approval records."""
        try:
            from app.policy.repository import get_repository
            return get_repository().list_enriched_approvals(limit=limit)
        except Exception as exc:
            logger.warning("Failed to list enriched approvals: %s", exc)
            return []

    def revalidate_before_execution(
        self,
        approval_id: str,
        context: ToolCallContext,
    ) -> Dict[str, Any]:
        """Re-run security checks before executing an approved action.

        This prevents stale approvals from bypassing freshly discovered threats.

        Args:
            approval_id: ID of the approval to revalidate.
            context: Tool call context for fresh evaluation.

        Returns:
            Dict with keys: passed (bool), risk_score, risk_level, decision, reason.
        """
        from app.config import settings
        from app.policy.repository import get_repository
        import uuid as _uuid

        result = {
            "id": f"reval-{_uuid.uuid4().hex[:8]}",
            "approval_id": approval_id,
            "passed": True,
            "risk_score": None,
            "risk_level": None,
            "decision": "ALLOW",
            "reason": "Revalidation passed — security context unchanged.",
            "revalidated_at": datetime.now(timezone.utc).isoformat(),
        }

        # Check enriched approval expiry
        enriched = get_repository().get_enriched_approval(approval_id)
        if enriched and enriched.get("expires_at"):
            expires_at = datetime.fromisoformat(enriched["expires_at"])
            if expires_at < datetime.now(timezone.utc):
                result["passed"] = False
                result["decision"] = "BLOCK"
                result["reason"] = "Approval has expired — revalidation blocked (fail-closed)."
                get_repository().save_revalidation_log(result)
                return result

        # Fresh risk assessment
        try:
            from app.risk_engine.engine import risk_engine
            if getattr(settings, "risk_engine_enabled", True):
                fresh_risk = risk_engine.assess(context)
                result["risk_score"] = fresh_risk.risk_score
                result["risk_level"] = fresh_risk.risk_level.value
                result["decision"] = fresh_risk.decision

                if fresh_risk.decision == "BLOCK":
                    result["passed"] = False
                    result["reason"] = (
                        f"Revalidation FAILED: Risk score escalated to "
                        f"{fresh_risk.risk_score}/100 ({fresh_risk.risk_level.value}). "
                        f"{fresh_risk.explanation}"
                    )
                elif fresh_risk.decision == "REQUIRE_APPROVAL":
                    result["passed"] = False
                    result["reason"] = (
                        f"Revalidation FAILED: Risk score {fresh_risk.risk_score}/100 "
                        f"still requires approval. {fresh_risk.explanation}"
                    )
        except Exception as exc:
            logger.warning("Revalidation risk assessment failed (fail-closed): %s", exc)
            if getattr(settings, "orchestration_fail_closed", True):
                result["passed"] = False
                result["decision"] = "BLOCK"
                result["reason"] = f"Revalidation degraded (fail-closed): {exc}"

        # Update enriched approval revalidation timestamp
        try:
            conn_data = {
                "revalidated_at": result["revalidated_at"],
                "revalidation_result": result["decision"],
            }
            enriched_updated = get_repository().get_enriched_approval(approval_id)
            if enriched_updated:
                enriched_updated.update(conn_data)
                get_repository().save_enriched_approval(enriched_updated)
        except Exception as exc:
            logger.warning("Failed to update enriched approval after revalidation: %s", exc)

        # Persist revalidation log
        try:
            get_repository().save_revalidation_log(result)
        except Exception as exc:
            logger.warning("Failed to save revalidation log: %s", exc)

        logger.info(
            "Revalidation for approval=%s | passed=%s | decision=%s",
            approval_id, result["passed"], result["decision"],
        )
        return result


# Global singleton
enriched_approval_manager = EnrichedApprovalManager()
