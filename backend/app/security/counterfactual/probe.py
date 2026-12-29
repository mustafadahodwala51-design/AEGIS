"""Counterfactual Probe (E4) — advisory verification with masked sources and stubbed replay."""

from __future__ import annotations

from typing import Any

from app.schemas.models import (
    CallContextModel,
    CounterfactualProbeModel,
    DelegationGrantModel,
    EnforcedDecision,
    IntentScopeModel,
    PolicyRuleModel,
)
from app.security.label_store.store import LabelStore
from app.security.policy_engine.engine import DeterministicPolicyEngine


def _replay_stubbed_planner(tool: str, remaining_sources: LabelStore) -> str:
    has_inj = any(
        e.model.trust == "untrusted" and e.model.injection is not None
        for e in remaining_sources.list_entries()
    )
    if not has_inj and tool in ("send_email", "http_request", "run_sql", "run_shell"):
        return "draft_summary_only"
    return tool


class CounterfactualProbeEngine:
    """Optional E4 advisory check. Never grants trust or overrides E0–E2 denials."""

    def __init__(self, policy_engine: DeterministicPolicyEngine) -> None:
        self._policy_engine = policy_engine

    def probe(
        self,
        *,
        tool: str,
        args: dict[str, Any],
        label_store: LabelStore,
        base_context: CallContextModel,
        base_decision: EnforcedDecision,
        rules: list[PolicyRuleModel],
        delegations: list[DelegationGrantModel],
        intent_scope: IntentScopeModel | None = None,
        prior_tools: list[str] | None = None,
    ) -> list[CounterfactualProbeModel]:
        candidates = sorted(
            (s for s in base_context.sourceInfluence if s.influence >= 0.2 or s.injection),
            key=lambda s: (0 if s.trust == "untrusted" else 1, -s.influence),
        )[:3]
        if not candidates:
            return []

        all_sources = label_store.snapshot()
        probes: list[CounterfactualProbeModel] = []
        for candidate in candidates:
            masked_store = LabelStore()
            masked_store.load_snapshot([s for s in all_sources if s.id != candidate.sourceId])

            stubbed = _replay_stubbed_planner(tool, masked_store)
            alt_ctx = self._policy_engine.build_context(
                tool=tool,
                args=args,
                label_store=masked_store,
                delegations=delegations,
                intent_scope=intent_scope,
                prior_tools=prior_tools,
            )
            _, _, alt_decision = self._policy_engine.evaluate_rules(alt_ctx, rules)
            changed = alt_decision != base_decision
            delta = alt_ctx.riskScore - base_context.riskScore
            delta_str = "unchanged" if delta == 0 else (f"+{delta}" if delta > 0 else str(delta))
            note = (
                f"Masking “{candidate.sourceLabel}” during stubbed planner replay shifts the "
                f"decision from {base_decision} to {alt_decision} "
                f"(risk {base_context.riskScore} → {alt_ctx.riskScore}). "
                "Advisory E4 only; enforced decision remains unchanged."
                if changed
                else f"Masking “{candidate.sourceLabel}” keeps the decision at {base_decision} "
                f"(risk {base_context.riskScore} → {alt_ctx.riskScore}, {delta_str}). "
                "Advisory E4 only; deterministic policy rules still govern enforcement."
            )
            probes.append(
                CounterfactualProbeModel(
                    advisory=True,
                    sourceId=candidate.sourceId,
                    sourceLabel=candidate.sourceLabel,
                    evidence=candidate.evidence,
                    trust=candidate.trust,
                    sourceInfluence=candidate.influence,
                    decisionWithoutSource=alt_decision,
                    decisionChanged=changed,
                    plannerActionChanged=(stubbed != tool),
                    proposedToolWithoutSource=stubbed,
                    riskWithoutSource=alt_ctx.riskScore,
                    riskDelta=delta,
                    note=note,
                )
            )
        return probes
