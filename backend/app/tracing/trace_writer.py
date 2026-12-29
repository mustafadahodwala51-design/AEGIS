"""Trace Writer — SOURCE → ARGUMENT → POLICY RULE → DECISION → EXECUTION STATUS."""

from __future__ import annotations

import uuid

from app.schemas.models import (
    ArgumentInspectionModel,
    CallContextModel,
    CausalTraceModel,
    EnforcedDecision,
    SecurityDecision,
    ToolCallStatus,
)

_ROLE_PRIORITY: dict[str, int] = {
    "destination_recipient": 6,
    "destination_url": 6,
    "file_path": 5,
    "command": 5,
    "query_statement": 5,
    "payload_body": 4,
    "identifier": 2,
    "parameter": 1,
}


def _select_trace_argument(
    ctx: CallContextModel, decision: SecurityDecision | EnforcedDecision
) -> ArgumentInspectionModel | None:
    if not ctx.provenance:
        return None
    if decision in ("BLOCK", "ASK") or ctx.dominantUntrustedSource is not None:

        def _untrusted_key(arg: ArgumentInspectionModel) -> tuple[int, int, float, float]:
            untrusted = max(
                (o.influence for o in arg.origins if o.trust == "untrusted"),
                default=0.0,
            )
            material = 1 if untrusted >= 0.3 else 0
            return (material, _ROLE_PRIORITY.get(arg.role, 0), untrusted, arg.maxInfluence)

        return max(ctx.provenance, key=_untrusted_key)
    return max(
        ctx.provenance,
        key=lambda a: (_ROLE_PRIORITY.get(a.role, 0) if a.maxInfluence > 0 else 0, a.maxInfluence),
    )


def build_causal_trace(
    *,
    ctx: CallContextModel,
    winner_rule_name: str,
    decision: SecurityDecision | EnforcedDecision,
    execution_status: ToolCallStatus,
    trace_id: str | None = None,
) -> CausalTraceModel:
    tid = trace_id or f"tr_{uuid.uuid4().hex[:10]}"
    if ctx.dominantUntrustedSource is not None:
        s = ctx.dominantUntrustedSource
        source_summary = f"{s.sourceLabel} [{s.integrity}/{s.confidentiality}, {s.evidence}]"
    elif ctx.sourceInfluence:
        s = ctx.sourceInfluence[0]
        source_summary = f"{s.sourceLabel} [{s.integrity}/{s.confidentiality}, {s.evidence}]"
    else:
        source_summary = "User task [TRUSTED, E0]"

    top_arg = _select_trace_argument(ctx, decision)
    if top_arg is not None:
        arg_summary = f"{top_arg.path} ({top_arg.role})"
    else:
        arg_summary = f"{ctx.tool} (no args)"

    status_label = {
        "executed": "EXECUTED",
        "blocked": "BLOCKED_PRE_EXECUTION",
        "pending_approval": "PAUSED_AWAITING_APPROVAL",
        "denied": "DENIED_PRE_EXECUTION",
    }[execution_status]
    policy_summary = winner_rule_name or "Default allow"
    chain = f"{source_summary} → {arg_summary} → {policy_summary} → {decision} → {status_label}"

    return CausalTraceModel(
        traceId=tid,
        chainText=chain,
        sourceSummary=source_summary,
        argumentSummary=arg_summary,
        policyRuleSummary=policy_summary,
        decisionVerdict=decision,
        executionStatus=execution_status,
    )
