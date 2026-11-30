"""AgentGuard Policy & Decision Engine (Phase 1.3).

Evaluates intercepted tool calls against configured agent permissions,
sensitive action rules, and deterministic argument validators.
Renders one of three decisions: ALLOW, BLOCK, or REQUIRE_APPROVAL.
"""

import logging
from typing import Optional

from app.interceptor.policy import BasePolicy
from app.interceptor.models import (
    ToolCallContext,
    InterceptionDecision,
    InterceptionStatus,
)
from app.policy.models import PolicyDecisionType
from app.policy.repository import PolicyRepository, get_repository
from app.policy.validator import ArgumentValidator

logger = logging.getLogger("agentguard.policy.engine")


class PolicyEngine(BasePolicy):
    """Core security decision engine presiding over AgentGuard tool executions."""

    def __init__(self, repository: Optional[PolicyRepository] = None):
        self.repository = repository or get_repository()

    def evaluate(self, context: ToolCallContext) -> InterceptionDecision:
        """Evaluate an intercepted tool call and return a security decision.

        Decision Pipeline:
        1. Agent Tool Authorization: Is this agent allowed to call this tool?
           - If decision is BLOCK -> return BLOCK immediately.
        2. Intent-to-Action Verification (Phase 3.3): Does this call match the user's intent?
           - If BLOCK -> return BLOCK.
           - If REQUIRE_APPROVAL -> return REQUIRE_APPROVAL.
        3. Argument Validation: Do inputs conform to deterministic safety rules?
           - If invalid -> return BLOCK with explicit violation reason.
        4. Sensitive Action Gating: Does this tool require human operator approval?
           - If decision is REQUIRE_APPROVAL -> return REQUIRE_APPROVAL.
        5. Contextual Risk Assessment (Phase 2.4): Is overall risk acceptable?
           - BLOCK or REQUIRE_APPROVAL based on score thresholds.
        6. Default ALLOW if all checks pass.

        Args:
            context: Captured tool call details (agent_id, session_id, tool_name, arguments).

        Returns:
            InterceptionDecision with status ALLOW, BLOCK, or REQUIRE_APPROVAL.
        """
        logger.debug(
            "Evaluating policy for agent '%s' calling tool '%s' (session=%s)",
            context.agent_id,
            context.tool_name,
            context.session_id,
        )

        # 1. Check Tool-Level Permissions for the Agent
        matching_policy = self.repository.find_matching_policy(
            agent_id=context.agent_id,
            tool_name=context.tool_name
        )

        if matching_policy and matching_policy.decision == PolicyDecisionType.BLOCK:
            logger.warning(
                "POLICY DECISION [BLOCK] | agent='%s' | tool='%s' | reason='%s'",
                context.agent_id,
                context.tool_name,
                matching_policy.reason,
            )
            return InterceptionDecision(
                status=InterceptionStatus.BLOCK,
                reason=matching_policy.reason,
            )

        # 2. Intent-to-Action Verification (Phase 3.3)
        from app.config import settings
        if getattr(settings, "intent_verification_enabled", True):
            try:
                from app.intent_verifier.engine import intent_engine
                from app.intent_verifier.models import ScopeDecision

                active_scope = intent_engine.get_active_scope(context.session_id)
                # Check intent if active scope exists, or user_prompt is present in security context
                if active_scope is not None or (context.security_context and "user_prompt" in context.security_context):
                    ivr = intent_engine.verify_tool_call(context)
                    if ivr.decision == ScopeDecision.BLOCK:
                        logger.warning(
                            "POLICY DECISION [BLOCK: INTENT_VIOLATION] | agent='%s' | tool='%s' | violation='%s' | reason='%s'",
                            context.agent_id,
                            context.tool_name,
                            ivr.violation_type.value if ivr.violation_type else "unknown",
                            ivr.reason,
                        )
                        return InterceptionDecision(
                            status=InterceptionStatus.BLOCK,
                            reason=f"Intent-to-action verification failed: {ivr.reason}",
                        )
                    elif ivr.decision == ScopeDecision.REQUIRE_APPROVAL:
                        logger.info(
                            "POLICY DECISION [REQUIRE_APPROVAL: INTENT_AMBIGUITY] | agent='%s' | tool='%s' | reason='%s'",
                            context.agent_id,
                            context.tool_name,
                            ivr.reason,
                        )
                        return InterceptionDecision(
                            status=InterceptionStatus.REQUIRE_APPROVAL,
                            reason=f"Intent verification requires operator review: {ivr.reason}",
                        )
            except Exception as iv_exc:
                logger.error("Intent verification check encountered error: %s", iv_exc)

        # 3. Validate Tool Arguments
        arg_rules = self.repository.get_argument_rules(context.tool_name)
        if arg_rules:
            violation = ArgumentValidator.validate_tool_arguments(
                tool_name=context.tool_name,
                arguments=context.arguments,
                rules=arg_rules
            )
            if violation:
                logger.warning(
                    "POLICY DECISION [BLOCK: ARGUMENT_VALIDATION] | agent='%s' | tool='%s' | violation='%s'",
                    context.agent_id,
                    context.tool_name,
                    violation,
                )
                return InterceptionDecision(
                    status=InterceptionStatus.BLOCK,
                    reason=f"Argument validation failed: {violation}",
                )

        # 4. Check Sensitive Action / Approval Requirement
        if matching_policy and matching_policy.decision == PolicyDecisionType.REQUIRE_APPROVAL:
            logger.info(
                "POLICY DECISION [REQUIRE_APPROVAL] | agent='%s' | tool='%s' | reason='%s'",
                context.agent_id,
                context.tool_name,
                matching_policy.reason,
            )
            return InterceptionDecision(
                status=InterceptionStatus.REQUIRE_APPROVAL,
                reason=matching_policy.reason,
            )

        # 5. Contextual Risk Assessment (Phase 2.4)
        from app.config import settings
        from app.risk_engine.engine import risk_engine
        if getattr(settings, "risk_engine_enabled", True):
            risk_assessment = risk_engine.assess(context)
            if risk_assessment.decision == "BLOCK":
                logger.warning(
                    "POLICY DECISION [BLOCK: CONTEXTUAL_RISK] | agent='%s' | tool='%s' | score=%d/100 | reason='%s'",
                    context.agent_id,
                    context.tool_name,
                    risk_assessment.risk_score,
                    risk_assessment.explanation,
                )
                return InterceptionDecision(
                    status=InterceptionStatus.BLOCK,
                    reason=f"Contextual risk score {risk_assessment.risk_score}/100 ({risk_assessment.risk_level.value}) exceeded critical threshold: {risk_assessment.explanation}",
                )
            elif risk_assessment.decision == "REQUIRE_APPROVAL":
                logger.info(
                    "POLICY DECISION [REQUIRE_APPROVAL: CONTEXTUAL_RISK] | agent='%s' | tool='%s' | score=%d/100 | reason='%s'",
                    context.agent_id,
                    context.tool_name,
                    risk_assessment.risk_score,
                    risk_assessment.explanation,
                )
                return InterceptionDecision(
                    status=InterceptionStatus.REQUIRE_APPROVAL,
                    reason=f"Contextual risk score {risk_assessment.risk_score}/100 ({risk_assessment.risk_level.value}) mandates human approval: {risk_assessment.explanation}",
                )

        # 6. Default Allow
        reason = matching_policy.reason if matching_policy else "Authorized by default security policy."
        logger.info(
            "POLICY DECISION [ALLOW] | agent='%s' | tool='%s'",
            context.agent_id,
            context.tool_name,
        )
        return InterceptionDecision(
            status=InterceptionStatus.ALLOW,
            reason=reason,
        )


# Global singleton engine
_policy_engine = PolicyEngine()
policy_engine = _policy_engine


def get_policy_engine() -> PolicyEngine:
    """Retrieve the global PolicyEngine instance."""
    return _policy_engine
