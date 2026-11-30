"""AgentGuard Security Interceptor (Phase 1.3).

Enforces that every tool invocation is inspected, evaluated against policies,
logged, audited, and gated if sensitive.
Prevents direct bypass of the security perimeter using thread/task-local context tokens.
"""

import time
import json
import uuid
import logging
import contextvars
from datetime import datetime, timezone
from typing import Dict, Any, Optional, Callable, List

from app.interceptor.models import (
    ToolCallContext,
    InterceptionDecision,
    InterceptionStatus,
    AuditLogRecord,
)
from app.interceptor.audit import audit_store
from app.interceptor.policy import BasePolicy
from app.config import settings
from app.sensitive_detector.detector import sensitive_detector
from app.response_inspector.inspector import response_inspector
from app.response_inspector.models import ResponseSecurityAction

logger = logging.getLogger("agentguard.interceptor")

# Thread/Task-local execution token used to verify authorization
_interceptor_token: contextvars.ContextVar[Optional[str]] = contextvars.ContextVar(
    "_interceptor_token", default=None
)


class SecurityBypassError(RuntimeError):
    """Raised when a tool is executed directly without passing through AgentGuard."""
    pass


def verify_interceptor_authorization(tool_name: str) -> None:
    """Check that current execution has been properly routed through the interceptor.

    Raises:
        SecurityBypassError: If no active interceptor token is found in the current context.
    """
    token = _interceptor_token.get()
    if not token:
        logger.critical(
            "SECURITY PERIMETER BREACH: Unauthorized direct execution attempt detected for tool '%s'!",
            tool_name
        )
        raise SecurityBypassError(
            f"Direct execution of tool '{tool_name}' forbidden. "
            f"All tool calls must be routed through AgentGuard Security Interceptor."
        )


class SecurityInterceptor:
    """Security Interceptor Gateway presiding between LangGraph and MCP Tools."""

    def __init__(self):
        # Lazy load PolicyEngine to prevent circular imports
        try:
            from app.policy.engine import get_policy_engine
            self._policies: List[BasePolicy] = [get_policy_engine()]
        except Exception:
            from app.interceptor.policy import DefaultAllowPolicy
            self._policies: List[BasePolicy] = [DefaultAllowPolicy()]

    def register_policy(self, policy: BasePolicy) -> None:
        """Add a security policy to the evaluation pipeline."""
        # Insert custom policies before the default engine
        self._policies.insert(0, policy)
        logger.info("Registered security policy: %s", policy.__class__.__name__)

    def remove_policy(self, policy_class) -> None:
        """Remove policies matching a specific class."""
        self._policies = [p for p in self._policies if not isinstance(p, policy_class)]

    def clear_policies(self) -> None:
        """Reset policy pipeline to the core PolicyEngine."""
        try:
            from app.policy.engine import get_policy_engine
            self._policies = [get_policy_engine()]
        except Exception:
            from app.interceptor.policy import DefaultAllowPolicy
            self._policies = [DefaultAllowPolicy()]

    def intercept_and_execute(
        self,
        context: ToolCallContext,
        executor: Callable[[Dict[str, Any]], str]
    ) -> str:
        """Inspect, authorize, evaluate policies, log, and execute a tool call request.

        Args:
            context: Captured metadata (agent_id, session_id, tool_name, arguments, timestamp).
            executor: The callable executing the underlying tool implementation.

        Returns:
            JSON string containing tool output, blocked violation, or approval requirement payload.
        """
        start_time = time.perf_counter()

        logger.info(
            "INTERCEPTION [START] | call_id=%s | agent=%s | session=%s | tool=%s | args=%s",
            context.call_id,
            context.agent_id,
            context.session_id,
            context.tool_name,
            context.arguments,
        )

        # Contextual Risk Scoring Assessment (Phase 2.4)
        from app.config import settings
        from app.policy.repository import get_repository
        from app.risk_engine.engine import risk_engine

        risk_assessment = None
        if getattr(settings, "risk_engine_enabled", True):
            try:
                risk_assessment = risk_engine.assess(context)
                get_repository().save_risk_assessment(risk_assessment)
            except Exception as r_exc:
                logger.error("Failed to compute/save contextual risk assessment: %s", r_exc)

        curr_risk_score = risk_assessment.risk_score if risk_assessment else None
        curr_risk_level = risk_assessment.risk_level.value if risk_assessment else None
        curr_risk_explanation = risk_assessment.explanation if risk_assessment else None

        # 1. Run sensitive data detection before execution
        from app.sensitive_detector.detector import sensitive_detector

        if getattr(settings, "sensitive_data_detection_enabled", True):
            detection_result = sensitive_detector.scan_arguments(context.arguments)
            if detection_result.threat_detected:
                elapsed_ms = round((time.perf_counter() - start_time) * 1000, 2)
                logger.warning(
                    "INTERCEPTION [SENSITIVE_DATA_BLOCK] | call_id=%s | tool=%s | max_sev=%s | reason=%s",
                    context.call_id,
                    context.tool_name,
                    detection_result.overall_severity.value if detection_result.overall_severity else "high",
                    detection_result.explanation,
                )
                safe_args = sensitive_detector.mask_arguments(context.arguments)
                audit_store.record(AuditLogRecord(
                    call_id=context.call_id,
                    agent_id=context.agent_id,
                    session_id=context.session_id,
                    tool_name=context.tool_name,
                    arguments=safe_args,
                    timestamp=context.timestamp,
                    decision=InterceptionStatus.BLOCK,
                    decision_reason=f"Blocked by sensitive data policy: {detection_result.explanation}",
                    execution_status="BLOCKED",
                    error_message="Sensitive data detection blocked tool execution.",
                    execution_duration_ms=elapsed_ms,
                    risk_score=curr_risk_score,
                    risk_level=curr_risk_level,
                    risk_explanation=curr_risk_explanation,
                ))
                get_repository().save_sensitive_log(detection_result, context)
                return json.dumps({
                    "status": "blocked",
                    "error": "SENSITIVE_DATA_DETECTED",
                    "reason": detection_result.explanation or "Sensitive data detected in tool arguments.",
                    "call_id": context.call_id,
                    "tool_name": context.tool_name,
                    "matches": [m.safe_dict() for m in detection_result.matches],
                }, indent=2)
            elif detection_result.is_suspicious:
                logger.info(
                    "INTERCEPTION [SENSITIVE_DATA_ALERT] | call_id=%s | tool=%s | matches=%d",
                    context.call_id,
                    context.tool_name,
                    len(detection_result.matches),
                )
                get_repository().save_sensitive_log(detection_result, context)

        # 2. Evaluate policies

        decision = InterceptionDecision(
            status=InterceptionStatus.ALLOW,
            reason="Authorized by default policy"
        )
        try:
            for policy in self._policies:
                pol_decision = policy.evaluate(context)
                decision = pol_decision
                if pol_decision.status in (
                    InterceptionStatus.BLOCK,
                    InterceptionStatus.REQUIRE_APPROVAL,
                    InterceptionStatus.ERROR
                ):
                    break
                elif pol_decision.modified_arguments:
                    context.arguments = pol_decision.modified_arguments
        except Exception as eval_exc:
            elapsed_ms = round((time.perf_counter() - start_time) * 1000, 2)
            logger.error(
                "INTERCEPTION [EVAL_ERROR] | call_id=%s | tool=%s | error=%s",
                context.call_id,
                context.tool_name,
                eval_exc,
                exc_info=True
            )
            audit_store.record(AuditLogRecord(
                call_id=context.call_id,
                agent_id=context.agent_id,
                session_id=context.session_id,
                tool_name=context.tool_name,
                arguments=context.arguments,
                timestamp=context.timestamp,
                decision=InterceptionStatus.ERROR,
                decision_reason=f"Policy evaluation failure: {str(eval_exc)}",
                execution_status="ERROR",
                error_message=str(eval_exc),
                execution_duration_ms=elapsed_ms,
                risk_score=curr_risk_score,
                risk_level=curr_risk_level,
                risk_explanation=curr_risk_explanation,
            ))
            return json.dumps({
                "status": "error",
                "error": "INTERCEPTION_EVALUATION_ERROR",
                "message": f"Security policy evaluation failed: {str(eval_exc)}",
                "call_id": context.call_id,
                "tool_name": context.tool_name
            }, indent=2)

        # 2. Handle Blocked decision
        if decision.status == InterceptionStatus.BLOCK:
            elapsed_ms = round((time.perf_counter() - start_time) * 1000, 2)
            logger.warning(
                "INTERCEPTION [BLOCKED] | call_id=%s | tool=%s | reason=%s",
                context.call_id,
                context.tool_name,
                decision.reason
            )
            audit_store.record(AuditLogRecord(
                call_id=context.call_id,
                agent_id=context.agent_id,
                session_id=context.session_id,
                tool_name=context.tool_name,
                arguments=context.arguments,
                timestamp=context.timestamp,
                decision=InterceptionStatus.BLOCK,
                decision_reason=decision.reason,
                execution_status="BLOCKED",
                error_message=decision.reason,
                execution_duration_ms=elapsed_ms,
                risk_score=curr_risk_score,
                risk_level=curr_risk_level,
                risk_explanation=curr_risk_explanation,
            ))
            return json.dumps({
                "status": "blocked",
                "error": "SECURITY_POLICY_VIOLATION",
                "reason": decision.reason or "Tool execution forbidden by security policy.",
                "call_id": context.call_id,
                "tool_name": context.tool_name
            }, indent=2)

        # 3. Handle REQUIRE_APPROVAL decision
        if decision.status == InterceptionStatus.REQUIRE_APPROVAL:
            elapsed_ms = round((time.perf_counter() - start_time) * 1000, 2)
            approval_id = f"appr-{uuid.uuid4().hex[:8]}"

            # Persist to SQLite approval queue
            try:
                from app.policy.repository import get_repository
                from app.policy.models import ApprovalRequest, ApprovalStatus
                approval_req = ApprovalRequest(
                    id=approval_id,
                    call_id=context.call_id,
                    agent_id=context.agent_id,
                    session_id=context.session_id,
                    tool_name=context.tool_name,
                    arguments=context.arguments,
                    status=ApprovalStatus.PENDING,
                    reason=decision.reason or "Sensitive action mandates human operator approval."
                )
                get_repository().create_approval(approval_req)
                if getattr(settings, "enriched_approvals_enabled", True):
                    try:
                        from app.orchestrator.approval_manager import enriched_approval_manager
                        red_team_findings = []
                        try:
                            from app.orchestrator.pipeline import orchestration_pipeline
                            red_team_findings = orchestration_pipeline._get_red_team_findings(context.agent_id)
                        except Exception:
                            pass
                        enriched_approval_manager.create_enriched_approval(
                            approval=approval_req,
                            risk_assessment=risk_assessment,
                            intent_result=None,
                            behavioral_result=None,
                            red_team_findings=red_team_findings,
                        )
                    except Exception as enr_exc:
                        logger.debug("Failed creating enriched approval record: %s", enr_exc)
            except Exception as repo_exc:
                logger.error("Failed to create approval request in repository: %s", repo_exc)

            logger.warning(
                "INTERCEPTION [REQUIRE_APPROVAL] | approval_id=%s | call_id=%s | tool=%s | reason=%s",
                approval_id,
                context.call_id,
                context.tool_name,
                decision.reason
            )

            audit_store.record(AuditLogRecord(
                call_id=context.call_id,
                agent_id=context.agent_id,
                session_id=context.session_id,
                tool_name=context.tool_name,
                arguments=context.arguments,
                timestamp=context.timestamp,
                decision=InterceptionStatus.REQUIRE_APPROVAL,
                decision_reason=decision.reason,
                execution_status="PENDING_APPROVAL",
                output_summary=f"Approval pending ID: {approval_id}",
                execution_duration_ms=elapsed_ms,
                risk_score=curr_risk_score,
                risk_level=curr_risk_level,
                risk_explanation=curr_risk_explanation,
            ))

            return json.dumps({
                "status": "requires_approval",
                "approval_id": approval_id,
                "call_id": context.call_id,
                "agent_id": context.agent_id,
                "session_id": context.session_id,
                "tool_name": context.tool_name,
                "arguments": context.arguments,
                "reason": decision.reason or "Action requires human approval.",
                "message": (
                    f"Sensitive action '{context.tool_name}' has been paused pending human approval. "
                    f"Approval ID: {approval_id}"
                )
            }, indent=2)

        # 4. Authorized execution: set authorization token and execute
        token = _interceptor_token.set(context.call_id)
        try:
            raw_result = executor(context.arguments)
            elapsed_ms = round((time.perf_counter() - start_time) * 1000, 2)

            # Tool Response Security Inspection (Phase 2.3 & 2.2)
            final_result = raw_result
            is_blocked_response = False
            if getattr(settings, "response_inspection_enabled", True) and isinstance(raw_result, str):
                insp_result = response_inspector.inspect_response(
                    response_text=raw_result,
                    tool_name=context.tool_name,
                    session_id=context.session_id,
                )
                if insp_result.findings:
                    get_repository().save_response_security_log(insp_result, context)
                    final_result = response_inspector.apply_action(raw_result, insp_result)
                    if insp_result.action == ResponseSecurityAction.BLOCK:
                        is_blocked_response = True
                    logger.info(
                        "INTERCEPTION [RESPONSE_INSPECTED] | call_id=%s | tool=%s | action=%s | findings=%d",
                        context.call_id,
                        context.tool_name,
                        insp_result.action.value,
                        len(insp_result.findings),
                    )
            elif getattr(settings, "sensitive_data_detection_enabled", True) and isinstance(raw_result, str):
                resp_detection = sensitive_detector.scan_response(raw_result, context.tool_name)
                if resp_detection.threat_detected:
                    get_repository().save_sensitive_log(
                        resp_detection,
                        context,
                        location_override=f"response:{context.tool_name}"
                    )
                    final_result = sensitive_detector.mask_text(raw_result)
                    logger.warning(
                        "INTERCEPTION [SENSITIVE_DATA_REDACTED] | call_id=%s | tool=%s | redacted_items=%d",
                        context.call_id,
                        context.tool_name,
                        len(resp_detection.matches)
                    )
                elif resp_detection.is_suspicious:
                    get_repository().save_sensitive_log(
                        resp_detection,
                        context,
                        location_override=f"response:{context.tool_name}"
                    )

            output_summary = final_result[:200] + "..." if len(final_result) > 200 else final_result

            exec_status = "BLOCKED" if is_blocked_response else "SUCCESS"
            logger.info(
                "INTERCEPTION [%s] | call_id=%s | tool=%s | duration=%.2fms",
                exec_status,
                context.call_id,
                context.tool_name,
                elapsed_ms
            )

            # If post-execution response has findings, evaluate post-execution risk
            if getattr(settings, "risk_engine_enabled", True) and isinstance(raw_result, str):
                try:
                    post_risk = risk_engine.assess(context, response_text=raw_result)
                    if len(post_risk.contributing_factors) > (len(risk_assessment.contributing_factors) if risk_assessment else 0):
                        get_repository().save_risk_assessment(post_risk)
                        curr_risk_score = post_risk.risk_score
                        curr_risk_level = post_risk.risk_level.value
                        curr_risk_explanation = post_risk.explanation
                except Exception as r_exc:
                    logger.debug("Post-execution risk assessment: %s", r_exc)

            safe_arguments = (
                sensitive_detector.mask_arguments(context.arguments)
                if getattr(settings, "sensitive_data_detection_enabled", True)
                else context.arguments
            )

            audit_store.record(AuditLogRecord(
                call_id=context.call_id,
                agent_id=context.agent_id,
                session_id=context.session_id,
                tool_name=context.tool_name,
                arguments=safe_arguments,
                timestamp=context.timestamp,
                decision=InterceptionStatus.BLOCK if is_blocked_response else InterceptionStatus.ALLOW,
                decision_reason="Tool response blocked by security inspector" if is_blocked_response else decision.reason,
                execution_status=exec_status,
                output_summary=output_summary,
                error_message="Tool response blocked due to security violations" if is_blocked_response else None,
                execution_duration_ms=elapsed_ms,
                risk_score=curr_risk_score,
                risk_level=curr_risk_level,
                risk_explanation=curr_risk_explanation,
            ))
            return final_result

        except Exception as exec_exc:
            elapsed_ms = round((time.perf_counter() - start_time) * 1000, 2)
            logger.error(
                "INTERCEPTION [FAILED] | call_id=%s | tool=%s | error=%s",
                context.call_id,
                context.tool_name,
                exec_exc,
                exc_info=True
            )

            audit_store.record(AuditLogRecord(
                call_id=context.call_id,
                agent_id=context.agent_id,
                session_id=context.session_id,
                tool_name=context.tool_name,
                arguments=context.arguments,
                timestamp=context.timestamp,
                decision=InterceptionStatus.ALLOW,
                decision_reason=decision.reason,
                execution_status="FAILED",
                error_message=str(exec_exc),
                execution_duration_ms=elapsed_ms,
                risk_score=curr_risk_score,
                risk_level=curr_risk_level,
                risk_explanation=curr_risk_explanation,
            ))

            return json.dumps({
                "status": "error",
                "error": "TOOL_EXECUTION_ERROR",
                "message": f"Execution failed for tool '{context.tool_name}': {str(exec_exc)}",
                "call_id": context.call_id,
                "tool_name": context.tool_name
            }, indent=2)

        finally:
            _interceptor_token.reset(token)

    def execute_approved_action(self, approval_id: str) -> str:
        """Execute an action that has received human operator approval.

        Enforces:
        - Must be in APPROVED status.
        - Must not be TIMED_OUT, REJECTED, or PENDING.
        - Replay prevention: cannot execute an already EXECUTED approval.
        - Token-authorized execution through AgentGuard perimeter.
        """
        from app.policy.repository import get_repository
        from app.policy.models import ApprovalStatus
        from app.agent.adapter import _execute_tool_implementation

        repo = get_repository()
        approval = repo.get_approval(approval_id)
        if not approval:
            raise ValueError(f"Approval request '{approval_id}' not found.")

        # Fail-closed checks on status and timeout
        if approval.status == ApprovalStatus.TIMED_OUT:
            raise ValueError(f"Approval request '{approval_id}' has timed out and cannot be executed.")
        if approval.status == ApprovalStatus.REJECTED:
            raise ValueError(f"Approval request '{approval_id}' was rejected by human operator. Execution forbidden.")
        if approval.status == ApprovalStatus.PENDING:
            raise ValueError(f"Approval request '{approval_id}' is still pending review. Cannot execute without authorization.")
        if approval.status == ApprovalStatus.EXECUTED:
            raise ValueError(f"Replay attack prevented: Approval '{approval_id}' has already been executed.")
        if approval.status != ApprovalStatus.APPROVED:
            raise ValueError(f"Invalid approval status '{approval.status.value}'.")

        # [PHASE 3.4] Pre-execution revalidation and expiry check
        if getattr(settings, "revalidation_before_execution", True):
            from app.orchestrator.approval_manager import enriched_approval_manager
            from app.interceptor.models import ToolCallContext
            appr_ctx = ToolCallContext(
                call_id=approval.call_id,
                agent_id=approval.agent_id,
                session_id=approval.session_id,
                tool_name=approval.tool_name,
                arguments=approval.arguments,
            )
            reval = enriched_approval_manager.revalidate_before_execution(approval_id, appr_ctx)
            if not reval.get("passed", True):
                logger.warning(
                    "PRE-EXECUTION REVALIDATION FAILED | approval_id=%s | reason=%s",
                    approval_id, reval.get("reason")
                )
                raise ValueError(f"Pre-execution revalidation failed: {reval.get('reason')}")

        # Set authorized execution token
        token = _interceptor_token.set(approval.call_id)
        start_time = time.perf_counter()
        logger.info(
            "INTERCEPTION [APPROVED_EXECUTION] | approval_id=%s | tool=%s | operator=%s",
            approval.id,
            approval.tool_name,
            approval.reviewer_id,
        )

        try:
            raw_result = _execute_tool_implementation(approval.tool_name, approval.arguments)
            elapsed_ms = round((time.perf_counter() - start_time) * 1000, 2)

            final_result = raw_result
            if getattr(settings, "response_inspection_enabled", True) and isinstance(raw_result, str):
                insp_result = response_inspector.inspect_response(
                    response_text=raw_result,
                    tool_name=approval.tool_name,
                    session_id=approval.session_id,
                )
                if insp_result.findings:
                    repo.save_response_security_log(insp_result, approval)
                    final_result = response_inspector.apply_action(raw_result, insp_result)
            elif getattr(settings, "sensitive_data_detection_enabled", True) and isinstance(raw_result, str):
                resp_detection = sensitive_detector.scan_response(raw_result, approval.tool_name)
                if resp_detection.threat_detected:
                    repo.save_sensitive_log(
                        resp_detection,
                        approval,
                        location_override=f"response:{approval.tool_name}"
                    )
                    final_result = sensitive_detector.mask_text(raw_result)
                elif resp_detection.is_suspicious:
                    repo.save_sensitive_log(
                        resp_detection,
                        approval,
                        location_override=f"response:{approval.tool_name}"
                    )

            output_summary = final_result[:200] + "..." if len(final_result) > 200 else final_result

            # Mark approval as EXECUTED in SQLite
            repo.mark_approval_executed(approval_id, output_summary)

            # Invalidate one-time auth token on execution (replay defense)
            try:
                enr = repo.get_enriched_approval(approval_id)
                if enr:
                    enr["one_time_auth_token"] = None
                    repo.save_enriched_approval(enr)
            except Exception:
                pass

            safe_args = (
                sensitive_detector.mask_arguments(approval.arguments)
                if getattr(settings, "sensitive_data_detection_enabled", True)
                else approval.arguments
            )

            # Record audit log with contextual risk
            appr_risk_score = None
            appr_risk_level = None
            appr_risk_explanation = None
            if getattr(settings, "risk_engine_enabled", True):
                try:
                    from app.risk_engine.engine import risk_engine
                    from app.interceptor.models import ToolCallContext
                    appr_ctx = ToolCallContext(
                        call_id=approval.call_id,
                        agent_id=approval.agent_id,
                        session_id=approval.session_id,
                        tool_name=approval.tool_name,
                        arguments=approval.arguments,
                    )
                    appr_risk = risk_engine.assess(appr_ctx, response_text=final_result)
                    repo.save_risk_assessment(appr_risk)
                    appr_risk_score = appr_risk.risk_score
                    appr_risk_level = appr_risk.risk_level.value
                    appr_risk_explanation = appr_risk.explanation
                except Exception as r_exc:
                    logger.debug("Failed assessing approved action risk: %s", r_exc)

            audit_store.record(AuditLogRecord(
                call_id=approval.call_id,
                agent_id=approval.agent_id,
                session_id=approval.session_id,
                tool_name=approval.tool_name,
                arguments=safe_args,
                timestamp=datetime.now(timezone.utc).isoformat(),
                decision=InterceptionStatus.ALLOW,
                decision_reason=f"Human approved by {approval.reviewer_id}: {approval.review_comment or 'Authorized'}",
                execution_status="SUCCESS",
                output_summary=output_summary,
                execution_duration_ms=elapsed_ms,
                risk_score=appr_risk_score,
                risk_level=appr_risk_level,
                risk_explanation=appr_risk_explanation,
            ))
            return final_result

        except Exception as exec_exc:
            elapsed_ms = round((time.perf_counter() - start_time) * 1000, 2)
            audit_store.record(AuditLogRecord(
                call_id=approval.call_id,
                agent_id=approval.agent_id,
                session_id=approval.session_id,
                tool_name=approval.tool_name,
                arguments=approval.arguments,
                timestamp=datetime.now(timezone.utc).isoformat(),
                decision=InterceptionStatus.ALLOW,
                decision_reason=f"Failed executing approved tool: {str(exec_exc)}",
                execution_status="FAILED",
                error_message=str(exec_exc),
                execution_duration_ms=elapsed_ms
            ))
            raise exec_exc
        finally:
            _interceptor_token.reset(token)

    def intercept_call(
        self,
        tool_name: str,
        arguments: Dict[str, Any],
        executor: Callable[[Dict[str, Any]], str],
        agent_id: str = "agentguard-agent",
        session_id: Optional[str] = None,
        security_context: Optional[Dict[str, Any]] = None,
        call_id: Optional[str] = None,
    ) -> str:
        """Helper to create context and route through intercept_and_execute."""
        ctx = ToolCallContext(
            call_id=call_id or f"call-{uuid.uuid4().hex[:12]}",
            agent_id=agent_id,
            session_id=session_id or f"sess-{uuid.uuid4().hex[:8]}",
            tool_name=tool_name,
            arguments=arguments,
            timestamp=datetime.now(timezone.utc).isoformat(),
            security_context=security_context
        )
        return self.intercept_and_execute(context=ctx, executor=executor)


# Global interceptor instance
interceptor = SecurityInterceptor()


def get_interceptor() -> SecurityInterceptor:
    """Retrieve global SecurityInterceptor instance."""
    return interceptor
