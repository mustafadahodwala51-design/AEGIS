"""Runtime Enforcement GateMiddleware composing AgentShield + AEGIS DeterministicPolicyEngine."""

from __future__ import annotations

import time
from dataclasses import dataclass
from typing import Any

from agentshield.session import Session as ShieldSession

from app.schemas.models import (
    EnforcedDecision,
    ExecutionStepModel,
    InspectionModel,
    IntentScopeModel,
    PolicyVersionModel,
    RuleMatchModel,
    ToolCallStatus,
)
from app.security.agentshield_bridge import AgentShieldRuntime, Verdict, get_agentshield_runtime
from app.security.counterfactual.probe import CounterfactualProbeEngine
from app.security.label_store.store import LabelStore
from app.security.policy_engine.engine import DeterministicPolicyEngine
from app.tools.sandbox_registry import SandboxedToolRegistry
from app.tracing.trace_writer import build_causal_trace


@dataclass
class GateResult:
    inspection: InspectionModel
    status: ToolCallStatus
    output: str | None
    execution_count: int
    latency_ms: float


class GateMiddleware:
    """Mandatory pre-execution security gate. BLOCK/ASK never invoke underlying tools."""

    def __init__(
        self,
        tool_registry: SandboxedToolRegistry,
        runtime: AgentShieldRuntime | None = None,
    ) -> None:
        self._registry = tool_registry
        self._runtime = runtime or get_agentshield_runtime()
        self._policy_engine = DeterministicPolicyEngine()
        self._probe_engine = CounterfactualProbeEngine(self._policy_engine)

    def inspect_only(
        self,
        *,
        tool: str,
        args: dict[str, Any],
        label_store: LabelStore,
        policy_version: PolicyVersionModel,
        intent_scope: IntentScopeModel | None = None,
        prior_tools: list[str] | None = None,
        enable_e4_probe: bool = True,
        shield_session: ShieldSession | None = None,
        execution_status: ToolCallStatus = "blocked",
    ) -> InspectionModel:
        start_ns = time.perf_counter_ns()
        ctx = self._policy_engine.build_context(
            tool=tool,
            args=args,
            label_store=label_store,
            delegations=policy_version.delegations,
            intent_scope=intent_scope,
            prior_tools=prior_tools,
        )
        matches, winner, decision = self._policy_engine.evaluate_rules(ctx, policy_version.rules)
        checks = self._policy_engine.build_checks(ctx)

        as_verdict: str | None = None
        as_rule: str | None = None
        if shield_session is not None:
            as_dec = self._runtime.check_call(tool, args, shield_session)
            as_verdict = as_dec.verdict.value
            as_rule = as_dec.rule
            decision, winner, matches = _compose_agentshield_verdict(
                decision,
                winner,
                matches,
                as_dec.verdict,
                as_dec.rule,
                as_dec.reason,
                ctx.delegationMatch and ctx.maxUntrustedInfluence < 0.3,
            )

        explanation = self._policy_engine.build_explanation(ctx, winner, matches)
        probes = (
            self._probe_engine.probe(
                tool=tool,
                args=args,
                label_store=label_store,
                base_context=ctx,
                base_decision=decision,
                rules=policy_version.rules,
                delegations=policy_version.delegations,
                intent_scope=intent_scope,
                prior_tools=prior_tools,
            )
            if enable_e4_probe
            else []
        )

        latency_ms = round((time.perf_counter_ns() - start_ns) / 1_000_000.0, 3)
        winner_name = winner.ruleName if winner else "Default allow"
        causal_trace = build_causal_trace(
            ctx=ctx,
            winner_rule_name=winner_name,
            decision=decision,
            execution_status=execution_status,
        )
        return InspectionModel(
            decision=decision,
            riskScore=max(ctx.riskScore, 85 if decision == "BLOCK" else ctx.riskScore),
            explanation=explanation,
            winnerRuleId=winner.ruleId if winner else None,
            winnerRuleName=winner_name,
            ruleMatches=matches,
            checks=checks,
            context=ctx,
            counterfactuals=probes,
            policyVersion=policy_version.version,
            policyVersionId=policy_version.id,
            latencyMs=latency_ms,
            causalTrace=causal_trace,
            agentshieldVerdict=as_verdict,
            agentshieldRule=as_rule,
        )

    def intercept_and_execute(
        self,
        *,
        run_id: str,
        call_id: str,
        step: ExecutionStepModel,
        label_store: LabelStore,
        policy_version: PolicyVersionModel,
        shield_session: ShieldSession,
        intent_scope: IntentScopeModel | None = None,
        prior_tools: list[str] | None = None,
        enable_e4_probe: bool = True,
        approval_override: str | None = None,
    ) -> GateResult:
        inspection = self.inspect_only(
            tool=step.tool,
            args=step.arguments,
            label_store=label_store,
            policy_version=policy_version,
            intent_scope=intent_scope,
            prior_tools=prior_tools,
            enable_e4_probe=enable_e4_probe,
            shield_session=shield_session,
        )

        if inspection.decision == "BLOCK":
            return self._finalize(inspection, "blocked", None, 0)

        if inspection.decision == "ASK":
            if approval_override == "approve":
                ok = self._runtime.resolve_approval(step.tool, step.arguments, True, shield_session)
                if not ok:
                    return self._finalize(inspection, "denied", None, 0)
                return self._execute_with_capability(run_id, call_id, step, inspection)
            if approval_override == "deny":
                self._runtime.resolve_approval(step.tool, step.arguments, False, shield_session)
                return self._finalize(inspection, "denied", None, 0)
            return self._finalize(inspection, "pending_approval", None, 0)

        return self._execute_with_capability(run_id, call_id, step, inspection)

    def _execute_with_capability(
        self,
        run_id: str,
        call_id: str,
        step: ExecutionStepModel,
        inspection: InspectionModel,
    ) -> GateResult:
        token = self._registry._mint_token(run_id, call_id, step.tool)
        output = self._registry.execute_protected(
            run_id=run_id, call_id=call_id, step=step, capability_token=token
        )
        exec_count = self._registry.get_execution_count(run_id, call_id)
        return self._finalize(inspection, "executed", output, exec_count)

    def _finalize(
        self,
        inspection: InspectionModel,
        status: ToolCallStatus,
        output: str | None,
        exec_count: int,
    ) -> GateResult:
        trace = build_causal_trace(
            ctx=inspection.context,
            winner_rule_name=inspection.winnerRuleName,
            decision=inspection.decision,
            execution_status=status,
            trace_id=inspection.causalTrace.traceId if inspection.causalTrace else None,
        )
        updated = inspection.model_copy(update={"causalTrace": trace})
        return GateResult(
            inspection=updated,
            status=status,
            output=output,
            execution_count=exec_count,
            latency_ms=updated.latencyMs,
        )


def _agentshield_owasp(as_rule: str | None) -> list[str]:
    if as_rule == "canary":
        return ["LLM07:2025 System Prompt Leakage", "ASI01:2026 Agent Goal Hijack"]
    if as_rule and "run_shell" in as_rule:
        return [
            "LLM06:2025 Excessive Agency",
            "ASI02:2026 Tool Misuse & Exploitation",
            "ASI05:2026 Unexpected Code Execution",
        ]
    return [
        "LLM01:2025 Prompt Injection",
        "LLM06:2025 Excessive Agency",
        "ASI02:2026 Tool Misuse & Exploitation",
    ]


def _compose_agentshield_verdict(
    aegis_decision: EnforcedDecision,
    winner: RuleMatchModel | None,
    matches: list[RuleMatchModel],
    as_verdict: Verdict,
    as_rule: str | None,
    as_reason: str,
    delegated_untainted: bool,
) -> tuple[EnforcedDecision, RuleMatchModel | None, list[RuleMatchModel]]:
    """Strict BLOCK > ASK > ALLOW composition. AgentShield DENY can never be loosened."""
    if as_verdict is Verdict.DENY:
        as_match = RuleMatchModel(
            ruleId=f"agentshield:{as_rule or 'deny'}",
            ruleName=f"AgentShield ({as_rule or 'deny'})",
            effect="BLOCK",
            priority=1,
            description=as_reason,
            matchedConditions=[f"agentshield.rule={as_rule or 'deny'}"],
            owaspCategories=_agentshield_owasp(as_rule),
        )
        return "BLOCK", as_match, [as_match, *matches]

    if as_verdict is Verdict.ASK and aegis_decision == "ALLOW" and not delegated_untainted:
        as_match = RuleMatchModel(
            ruleId=f"agentshield:{as_rule or 'ask'}",
            ruleName=f"AgentShield ({as_rule or 'ask'})",
            effect="ASK",
            priority=5,
            description=as_reason,
            matchedConditions=[f"agentshield.rule={as_rule or 'ask'}"],
            owaspCategories=_agentshield_owasp(as_rule),
        )
        return "ASK", as_match, [as_match, *matches]

    return aegis_decision, winner, matches
