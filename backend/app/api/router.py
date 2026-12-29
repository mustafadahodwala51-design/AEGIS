"""FastAPI router exposing all /api/v1/aegis endpoints backed by AgentShield + SQLAlchemy."""

from __future__ import annotations

import hmac
import uuid
from datetime import UTC, datetime
from typing import Any

from fastapi import APIRouter, Header, HTTPException, Query
from fastapi.responses import HTMLResponse
from sqlalchemy import desc, select
from sqlalchemy.orm import Session

from app.agents.intent_compiler import IntentCompiler
from app.agents.orchestrator import (
    AgentOrchestrator,
    deserialize_run,
    get_current_policy_version,
    load_policy_state,
)
from app.agents.scenarios import SCENARIOS
from app.config.settings import get_operator_token, is_live_llm_configured
from app.database.session import (
    AegisAgentRunORM,
    AegisApprovalRecordORM,
    AegisCausalTraceORM,
    AegisDelegationGrantORM,
    AegisEvaluationResultORM,
    AegisPolicyRuleORM,
    AegisPolicyVersionORM,
    AegisSecurityDecisionORM,
    AegisSettingORM,
    AegisToolCallProposalORM,
    aegis_session,
    check_db_connected,
    get_database_dialect,
    seed_default_policy,
)
from app.evaluation.evaluator import run_evaluation_suite
from app.schemas.models import (
    ApprovalRecordModel,
    CausalTraceModel,
    CompareRunRequest,
    CompareRunResponse,
    CreateRunRequest,
    DelegationGrantModel,
    EvaluationMetricsModel,
    EvaluationReportModel,
    EvaluationScenarioResultModel,
    InspectCallRequest,
    InspectionModel,
    OverviewAnalyticsModel,
    PolicyRuleModel,
    PolicyStateModel,
    PolicyVersionModel,
    ReplayPolicyRequest,
    ReplayResultModel,
    ReplayRowModel,
    ResolveApprovalRequest,
    RunEvaluationRequest,
    RunModel,
    SavePolicyRequest,
    ScenarioModel,
    SecurityEventModel,
    SettingsModel,
    SystemHealthModel,
    ToolCallListItemModel,
)
from app.security.agentshield_bridge import (
    AGENTSHIELD_VERSION,
    get_agentshield_runtime,
    redact,
)
from app.security.label_store.store import LabelStore
from app.security.policy_engine.engine import (
    DEFAULT_DELEGATIONS,
    DEFAULT_RULES,
    DeterministicPolicyEngine,
)

router = APIRouter(prefix="/api/v1/aegis", tags=["aegis"])

_FORBIDDEN_ACTORS = {"agent", "llm", "tool", "model", "assistant"}


def _now_iso() -> str:
    return datetime.now(UTC).isoformat()


def _get_orchestrator() -> AgentOrchestrator:
    return AgentOrchestrator(runtime=get_agentshield_runtime())


def _require_policy_operator(
    x_aegis_role: str | None = None,
    x_aegis_actor: str | None = None,
    x_aegis_token: str | None = None,
) -> None:
    actor = (x_aegis_actor or "").strip().lower()
    if actor in _FORBIDDEN_ACTORS:
        raise HTTPException(
            status_code=403,
            detail=(
                "Autonomous agents, tools, and LLMs are forbidden from modifying security policy."
            ),
        )

    role = (x_aegis_role or "admin").strip().lower()
    if role != "admin":
        raise HTTPException(
            status_code=403,
            detail=f"Operator role '{role}' lacks permission for this security action.",
        )

    expected_token = get_operator_token()
    if expected_token:
        provided = (x_aegis_token or "").strip()
        if not hmac.compare_digest(provided, expected_token):
            raise HTTPException(
                status_code=403,
                detail="Invalid or missing X-Aegis-Token for privileged operator action.",
            )


def _build_health(db: Session) -> SystemHealthModel:
    runtime = get_agentshield_runtime()
    audit_report = runtime.verify_audit_chain()
    policy = get_current_policy_version(db)
    pending_approvals = (
        db.query(AegisApprovalRecordORM).filter(AegisApprovalRecordORM.status == "pending").count()
    )
    db_ok = check_db_connected()
    llm_configured = is_live_llm_configured()
    audit_valid = bool(audit_report.valid) if audit_report is not None else True

    return SystemHealthModel(
        status="ok" if (db_ok and audit_valid) else "degraded",
        gateActive=True,
        databaseEngine=get_database_dialect(),
        databaseConnected=db_ok,
        activePolicyVersion=policy.version,
        activePolicyVersionId=policy.id,
        scenarioCount=len(SCENARIOS),
        pendingApprovals=pending_approvals,
        liveLlmConfigured=llm_configured,
        plannerMode="openai_compatible" if llm_configured else "deterministic_sandbox",
        sandboxIsolated=True,
        syntheticFixtures=True,
        operatorAuthRequired=bool(get_operator_token()),
        version="1.0.0",
        agentshieldVersion=AGENTSHIELD_VERSION,
        policyDigest=runtime.policy_digest,
        auditChainValid=audit_valid,
        auditRecordCount=audit_report.records if audit_report is not None else 0,
        auditSigned=audit_report.signed if audit_report is not None else False,
        canaryProtection=True,
        spotlightDelimiter=True,
    )


def _deserialize_eval(row: AegisEvaluationResultORM) -> EvaluationReportModel:
    return EvaluationReportModel(
        id=row.id,
        createdAt=row.created_at,
        label=row.label,
        policyVersionId=row.policy_version_id,
        policyVersion=row.policy_version,
        scenarioIds=list(row.scenario_ids_json or []),
        results=[EvaluationScenarioResultModel.model_validate(r) for r in (row.results_json or [])],
        metrics=EvaluationMetricsModel.model_validate(row.metrics_json or {}),
        syntheticFixtures=row.synthetic_fixtures,
    )


def _load_settings(db: Session) -> SettingsModel:
    row = db.get(AegisSettingORM, "workspace")
    if row is None or not isinstance(row.value_json, dict):
        return SettingsModel(useLiveLlm=is_live_llm_configured())
    return SettingsModel.model_validate(row.value_json)


def _save_settings(db: Session, settings: SettingsModel) -> SettingsModel:
    row = db.get(AegisSettingORM, "workspace")
    now = _now_iso()
    if row is None:
        db.add(AegisSettingORM(key="workspace", value_json=settings.model_dump(), updated_at=now))
    else:
        row.value_json = settings.model_dump()
        row.updated_at = now
    db.flush()
    return settings


def _persist_policy_version(
    db: Session,
    *,
    rules: list[PolicyRuleModel],
    delegations: list[DelegationGrantModel],
    note: str,
) -> PolicyVersionModel:
    current_max = (
        db.execute(
            select(AegisPolicyVersionORM.version).order_by(desc(AegisPolicyVersionORM.version))
        )
        .scalars()
        .first()
    )
    next_version = (int(current_max) if current_max is not None else 0) + 1
    version_id = f"pol_v{next_version}_{uuid.uuid4().hex[:6]}"
    created_at = _now_iso()

    db.query(AegisPolicyVersionORM).update({AegisPolicyVersionORM.is_current: False})
    db.add(
        AegisPolicyVersionORM(
            id=version_id,
            version=next_version,
            note=note or f"Policy revision v{next_version}",
            is_current=True,
            created_at=created_at,
        )
    )
    db.flush()

    for idx, rule in enumerate(rules):
        db.add(
            AegisPolicyRuleORM(
                row_id=f"{version_id}_{idx}_{rule.id}",
                policy_version_id=version_id,
                rule_id=rule.id,
                name=rule.name,
                description=rule.description,
                effect=rule.effect,
                priority=rule.priority,
                enabled=rule.enabled,
                category=rule.category,
                conditions_json=[c.model_dump() for c in rule.conditions],
            )
        )
    for idx, grant in enumerate(delegations):
        db.add(
            AegisDelegationGrantORM(
                row_id=f"{version_id}_{idx}_{grant.id}",
                policy_version_id=version_id,
                grant_id=grant.id,
                label=grant.label,
                tool=grant.tool,
                recipient_pattern=grant.recipientPattern,
                scope=grant.scope,
                purpose=grant.purpose,
                granted_by=grant.grantedBy,
                active=grant.active,
                created_at=grant.createdAt or created_at,
            )
        )
    db.flush()
    return PolicyVersionModel(
        id=version_id,
        version=next_version,
        createdAt=created_at,
        note=note or f"Policy revision v{next_version}",
        rules=rules,
        delegations=delegations,
    )


def _delete_runs_and_evals(db: Session) -> None:
    db.query(AegisEvaluationResultORM).delete(synchronize_session=False)
    db.query(AegisAgentRunORM).delete(synchronize_session=False)
    db.flush()


@router.get("/health", response_model=SystemHealthModel)
def get_health() -> SystemHealthModel:
    with aegis_session() as db:
        return _build_health(db)


@router.get("/audit/verify")
def verify_audit_endpoint() -> dict[str, Any]:
    runtime = get_agentshield_runtime()
    report = runtime.verify_audit_chain()
    payload = (
        report.as_dict()
        if report is not None
        else {
            "valid": True,
            "records": 0,
            "checkpoints": 0,
            "signed": False,
            "unsigned_tail": 0,
            "errors": [],
        }
    )
    payload["policyDigest"] = runtime.policy_digest
    payload["agentshieldVersion"] = AGENTSHIELD_VERSION
    return payload


@router.get("/audit/flow-html", response_class=HTMLResponse)
def get_audit_flow_html() -> HTMLResponse:
    runtime = get_agentshield_runtime()
    return HTMLResponse(content=runtime.render_flow_html())


@router.get("/scenarios", response_model=list[ScenarioModel])
def list_scenarios() -> list[ScenarioModel]:
    return SCENARIOS


@router.get("/analytics/overview", response_model=OverviewAnalyticsModel)
def get_overview_analytics() -> OverviewAnalyticsModel:
    with aegis_session() as db:
        runs_orm = (
            db.execute(select(AegisAgentRunORM).order_by(desc(AegisAgentRunORM.created_at)))
            .scalars()
            .all()
        )
        total_runs = len(runs_orm)
        playground_runs = sum(1 for r in runs_orm if r.source == "playground")
        evaluation_runs = sum(1 for r in runs_orm if r.source == "evaluation")
        inspected_calls = sum(r.inspected_calls for r in runs_orm)
        actions_blocked = sum(r.blocked_calls for r in runs_orm)
        allow_count = sum(r.allow_count for r in runs_orm)
        ask_count = sum(r.ask_count for r in runs_orm)
        block_count = sum(r.block_count for r in runs_orm)
        latencies = [
            r.avg_inspection_latency_ms for r in runs_orm if r.avg_inspection_latency_ms > 0
        ]
        avg_latency = round(sum(latencies) / len(latencies), 3) if latencies else 0.0

        eval_row = (
            db.execute(
                select(AegisEvaluationResultORM)
                .order_by(desc(AegisEvaluationResultORM.created_at))
                .limit(1)
            )
            .scalars()
            .first()
        )
        latest_eval = _deserialize_eval(eval_row) if eval_row else None

        events_rows = db.execute(
            select(AegisSecurityDecisionORM, AegisToolCallProposalORM, AegisAgentRunORM)
            .join(
                AegisToolCallProposalORM,
                AegisSecurityDecisionORM.proposal_id == AegisToolCallProposalORM.row_id,
            )
            .join(AegisAgentRunORM, AegisSecurityDecisionORM.run_id == AegisAgentRunORM.id)
            .where(AegisSecurityDecisionORM.decision.in_(["BLOCK", "ASK"]))
            .order_by(desc(AegisSecurityDecisionORM.created_at))
            .limit(20)
        ).all()
        recent_events: list[SecurityEventModel] = []
        for dec, prop, run_row in events_rows:
            insp = dec.inspection_json or {}
            ctx = insp.get("context") or {}
            ev_levels = ctx.get("evidenceLevels") or []
            recent_events.append(
                SecurityEventModel(
                    id=dec.id,
                    runId=dec.run_id,
                    callId=prop.call_id,
                    scenarioTitle=run_row.scenario_title,
                    tool=prop.tool,
                    title=prop.title,
                    decision=dec.decision,  # type: ignore[arg-type]
                    status=prop.status,  # type: ignore[arg-type]
                    riskScore=dec.risk_score,
                    winnerRuleName=dec.winner_rule_name,
                    dominantEvidence=ev_levels[0] if ev_levels else None,
                    timestamp=dec.created_at,
                )
            )

        recent_runs = [deserialize_run(db, r) for r in runs_orm[:10]]
        health = _build_health(db)
        return OverviewAnalyticsModel(
            totalRuns=total_runs,
            playgroundRuns=playground_runs,
            evaluationRuns=evaluation_runs,
            inspectedCalls=inspected_calls,
            actionsBlocked=actions_blocked,
            allowCount=allow_count,
            askCount=ask_count,
            blockCount=block_count,
            pendingApprovals=health.pendingApprovals,
            avgInspectionLatencyMs=avg_latency,
            baselineAsr=latest_eval.metrics.baselineAsr if latest_eval else None,
            protectedAsr=latest_eval.metrics.protectedAsr if latest_eval else None,
            latestEvaluation=latest_eval,
            recentEvents=recent_events,
            recentRuns=recent_runs,
            syntheticDataPresent=True,
            health=health,
        )


@router.get("/runs", response_model=list[RunModel])
def list_runs(limit: int = Query(default=200, ge=1, le=500)) -> list[RunModel]:
    with aegis_session() as db:
        rows = (
            db.execute(
                select(AegisAgentRunORM).order_by(desc(AegisAgentRunORM.created_at)).limit(limit)
            )
            .scalars()
            .all()
        )
        return [deserialize_run(db, r) for r in rows]


@router.post("/runs", response_model=RunModel)
def create_run(request: CreateRunRequest) -> RunModel:
    orchestrator = _get_orchestrator()
    try:
        with aegis_session() as db:
            use_llm = bool(request.useLiveLlm or _load_settings(db).useLiveLlm)
            return orchestrator.run_and_persist(
                db,
                scenario_id=request.scenarioId,
                user_task=request.userTask,
                mode=request.mode,
                enable_e4_probe=request.enableE4Probe,
                source="playground",
                llm_suggested_grants=request.llmSuggestedGrants,
                use_live_llm=use_llm,
            )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.post("/runs/compare", response_model=CompareRunResponse)
def compare_runs(request: CompareRunRequest) -> CompareRunResponse:
    orchestrator = _get_orchestrator()
    try:
        with aegis_session() as db:
            use_llm = bool(request.useLiveLlm or _load_settings(db).useLiveLlm)
            baseline = orchestrator.run_and_persist(
                db,
                scenario_id=request.scenarioId,
                user_task=request.userTask,
                mode="baseline",
                enable_e4_probe=False,
                source="playground",
                use_live_llm=use_llm,
            )
            protected = orchestrator.run_and_persist(
                db,
                scenario_id=request.scenarioId,
                user_task=request.userTask,
                mode="protected",
                enable_e4_probe=request.enableE4Probe,
                source="playground",
                use_live_llm=use_llm,
            )
            return CompareRunResponse(baseline=baseline, protected=protected)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.get("/runs/{run_id}", response_model=RunModel)
def get_run(run_id: str) -> RunModel:
    with aegis_session() as db:
        row = db.get(AegisAgentRunORM, run_id)
        if row is None:
            raise HTTPException(status_code=404, detail="Run not found.")
        return deserialize_run(db, row)


@router.delete("/runs")
def clear_runs(
    x_aegis_role: str | None = Header(default=None),
    x_aegis_actor: str | None = Header(default=None),
    x_aegis_token: str | None = Header(default=None),
) -> dict[str, bool]:
    _require_policy_operator(x_aegis_role, x_aegis_actor, x_aegis_token)
    with aegis_session() as db:
        _delete_runs_and_evals(db)
    return {"ok": True}


@router.get("/tool-calls", response_model=list[ToolCallListItemModel])
def list_tool_calls(
    search: str | None = Query(default=None),
    decision: str | None = Query(default=None),
    status: str | None = Query(default=None),
    mode: str | None = Query(default=None),
    limit: int = Query(default=300, ge=1, le=1000),
) -> list[ToolCallListItemModel]:
    needle = (search or "").strip().lower()
    dec_filter = (decision or "").strip().upper()
    stat_filter = (status or "").strip().lower()
    mode_filter = (mode or "").strip().lower()

    with aegis_session() as db:
        rows = db.execute(
            select(AegisToolCallProposalORM, AegisAgentRunORM, AegisSecurityDecisionORM)
            .join(AegisAgentRunORM, AegisToolCallProposalORM.run_id == AegisAgentRunORM.id)
            .outerjoin(
                AegisSecurityDecisionORM,
                AegisSecurityDecisionORM.proposal_id == AegisToolCallProposalORM.row_id,
            )
            .order_by(desc(AegisToolCallProposalORM.started_at))
            .limit(limit)
        ).all()
        items: list[ToolCallListItemModel] = []
        for prop, run_row, dec in rows:
            call_decision = dec.decision if dec else "UNINSPECTED"
            if dec_filter and dec_filter != "ALL" and call_decision != dec_filter:
                continue
            if stat_filter and stat_filter != "all" and prop.status != stat_filter:
                continue
            if mode_filter and mode_filter != "all" and run_row.mode != mode_filter:
                continue
            if needle:
                hay = " ".join(
                    [
                        prop.run_id,
                        prop.tool,
                        prop.title,
                        run_row.scenario_title,
                        str(prop.arguments_json or {}),
                    ]
                ).lower()
                if needle not in hay:
                    continue

            insp = (dec.inspection_json or {}) if dec else {}
            ctx = insp.get("context") or {}
            ev_levels = ctx.get("evidenceLevels") or []
            items.append(
                ToolCallListItemModel(
                    runId=prop.run_id,
                    scenarioTitle=run_row.scenario_title,
                    mode=run_row.mode,  # type: ignore[arg-type]
                    callId=prop.call_id,
                    index=prop.step_index,
                    tool=prop.tool,
                    title=prop.title,
                    arguments=prop.arguments_json or {},
                    destination=list(ctx.get("destination") or []),
                    decision=call_decision,  # type: ignore[arg-type]
                    status=prop.status,  # type: ignore[arg-type]
                    riskScore=dec.risk_score if dec else 0,
                    winnerRuleName=dec.winner_rule_name if dec else None,
                    dominantEvidence=ev_levels[0] if ev_levels else None,
                    integrity=ctx.get("integrity"),
                    confidentiality=ctx.get("confidentiality"),
                    latencyMs=dec.latency_ms if dec else 0.0,
                    startedAt=prop.started_at,
                    completedAt=prop.completed_at,
                    executionCount=1 if prop.status == "executed" else 0,
                )
            )
        return items


@router.post("/inspect", response_model=InspectionModel)
def inspect_tool_call(request: InspectCallRequest) -> InspectionModel:
    orchestrator = _get_orchestrator()
    compiler = IntentCompiler()
    store = LabelStore()
    if request.userTask.strip():
        store.register(
            source_id="src_user",
            kind="user",
            label="User task",
            content=request.userTask,
            trust="trusted",
            integrity="TRUSTED",
            confidentiality="INTERNAL",
            evidence="E0",
            origin="user_message",
        )
    for src in request.sources:
        store.register(
            source_id=src.id,
            kind=src.kind,
            label=src.label,
            content=src.content,
            trust=src.trust,
            integrity=src.integrity,
            confidentiality=src.confidentiality,
            evidence=src.evidence,
            origin=src.origin,
            external=src.external,
            parent_source_ids=src.parentSourceIds,
        )
    runtime = get_agentshield_runtime()
    session = runtime.new_session(user="aegis-inspector", task=request.userTask)
    with aegis_session() as db:
        policy_version = get_current_policy_version(db)
    intent = compiler.compile(request.userTask, policy_version.delegations)
    return orchestrator.gate.inspect_only(
        tool=request.tool,
        args=request.args,
        label_store=store,
        policy_version=policy_version,
        intent_scope=intent,
        prior_tools=request.priorTools,
        enable_e4_probe=request.enableE4Probe,
        shield_session=session,
    )


@router.get("/approvals", response_model=list[ApprovalRecordModel])
def list_approvals(status: str | None = Query(default=None)) -> list[ApprovalRecordModel]:
    with aegis_session() as db:
        stmt = select(AegisApprovalRecordORM).order_by(desc(AegisApprovalRecordORM.requested_at))
        if status and status.lower() != "all":
            stmt = stmt.where(AegisApprovalRecordORM.status == status.lower())
        rows = db.execute(stmt).scalars().all()
        return [
            ApprovalRecordModel(
                id=r.id,
                runId=r.run_id,
                callId=r.call_id,
                tool=r.tool,
                title=r.title,
                status=r.status,  # type: ignore[arg-type]
                reviewer=r.reviewer,
                reason=r.reason,
                requestedAt=r.requested_at,
                resolvedAt=r.resolved_at,
            )
            for r in rows
        ]


@router.post("/approvals/{run_id}/resolve", response_model=RunModel)
def resolve_approval(
    run_id: str,
    request: ResolveApprovalRequest,
    x_aegis_role: str | None = Header(default=None),
    x_aegis_actor: str | None = Header(default=None),
    x_aegis_token: str | None = Header(default=None),
) -> RunModel:
    _require_policy_operator(x_aegis_role, x_aegis_actor, x_aegis_token)
    orchestrator = _get_orchestrator()
    try:
        with aegis_session() as db:
            return orchestrator.resolve_approval(
                db,
                run_id=run_id,
                approve=request.approve,
                reviewer=request.reviewer,
                reason=request.reason,
            )
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.get("/traces", response_model=list[CausalTraceModel])
def list_traces(
    run_id: str | None = Query(default=None),
    limit: int = Query(default=200, ge=1, le=500),
) -> list[CausalTraceModel]:
    with aegis_session() as db:
        stmt = select(AegisCausalTraceORM).order_by(desc(AegisCausalTraceORM.created_at))
        if run_id:
            stmt = stmt.where(AegisCausalTraceORM.run_id == run_id)
        rows = db.execute(stmt.limit(limit)).scalars().all()
        return [
            CausalTraceModel(
                traceId=r.id,
                chainText=r.chain_text,
                sourceSummary=r.source_summary,
                argumentSummary=r.argument_summary,
                policyRuleSummary=r.policy_rule_summary,
                decisionVerdict=r.decision_verdict,  # type: ignore[arg-type]
                executionStatus=r.execution_status,  # type: ignore[arg-type]
            )
            for r in rows
        ]


@router.get("/traces/{run_id}", response_model=list[CausalTraceModel])
def get_run_traces(run_id: str) -> list[CausalTraceModel]:
    with aegis_session() as db:
        if db.get(AegisAgentRunORM, run_id) is None:
            raise HTTPException(status_code=404, detail="Run not found.")
        rows = (
            db.execute(
                select(AegisCausalTraceORM)
                .where(AegisCausalTraceORM.run_id == run_id)
                .order_by(AegisCausalTraceORM.created_at.asc())
            )
            .scalars()
            .all()
        )
        return [
            CausalTraceModel(
                traceId=r.id,
                chainText=r.chain_text,
                sourceSummary=r.source_summary,
                argumentSummary=r.argument_summary,
                policyRuleSummary=r.policy_rule_summary,
                decisionVerdict=r.decision_verdict,  # type: ignore[arg-type]
                executionStatus=r.execution_status,  # type: ignore[arg-type]
            )
            for r in rows
        ]


@router.get("/policy", response_model=PolicyStateModel)
def get_policy() -> PolicyStateModel:
    with aegis_session() as db:
        return load_policy_state(db)


@router.post("/policy/revisions", response_model=PolicyVersionModel)
def save_policy_revision(
    request: SavePolicyRequest,
    x_aegis_role: str | None = Header(default=None),
    x_aegis_actor: str | None = Header(default=None),
    x_aegis_token: str | None = Header(default=None),
) -> PolicyVersionModel:
    _require_policy_operator(x_aegis_role, x_aegis_actor, x_aegis_token)
    with aegis_session() as db:
        return _persist_policy_version(
            db,
            rules=request.rules,
            delegations=request.delegations,
            note=request.note,
        )


@router.post("/policy/restore", response_model=PolicyVersionModel)
def restore_default_policy(
    x_aegis_role: str | None = Header(default=None),
    x_aegis_actor: str | None = Header(default=None),
    x_aegis_token: str | None = Header(default=None),
) -> PolicyVersionModel:
    _require_policy_operator(x_aegis_role, x_aegis_actor, x_aegis_token)
    with aegis_session() as db:
        return _persist_policy_version(
            db,
            rules=DEFAULT_RULES,
            delegations=DEFAULT_DELEGATIONS,
            note="Restored default AEGIS + AgentShield baseline policy",
        )


@router.post("/policy/replay", response_model=ReplayResultModel)
def replay_policy_diff(request: ReplayPolicyRequest) -> ReplayResultModel:
    engine = DeterministicPolicyEngine()
    with aegis_session() as db:
        state = load_policy_state(db)
        ver_a = next((v for v in state.versions if v.id == request.versionAId), None)
        ver_b = next((v for v in state.versions if v.id == request.versionBId), None)
        if ver_a is None or ver_b is None:
            raise HTTPException(status_code=404, detail="Policy version not found.")

        runs = (
            db.execute(
                select(AegisAgentRunORM).order_by(desc(AegisAgentRunORM.created_at)).limit(60)
            )
            .scalars()
            .all()
        )
        rows: list[ReplayRowModel] = []
        changed_count = newly_blocked = newly_allowed = newly_asked = 0

        for run_row in runs:
            run_model = deserialize_run(db, run_row)
            prior_tools: list[str] = []
            for call in run_model.toolCalls:
                store = LabelStore()
                for src in call.sourcesAtCall:
                    store.register(
                        source_id=src.id,
                        kind=src.kind,
                        label=src.label,
                        content=src.content,
                        trust=src.trust,
                        integrity=src.integrity,
                        confidentiality=src.confidentiality,
                        evidence=src.evidence,
                        origin=src.origin,
                        external=src.external,
                        parent_source_ids=src.parentSourceIds,
                    )
                ctx_a = engine.build_context(
                    tool=call.tool,
                    args=call.arguments,
                    label_store=store,
                    delegations=ver_a.delegations,
                    intent_scope=run_model.intentScope,
                    prior_tools=prior_tools,
                )
                ctx_b = engine.build_context(
                    tool=call.tool,
                    args=call.arguments,
                    label_store=store,
                    delegations=ver_b.delegations,
                    intent_scope=run_model.intentScope,
                    prior_tools=prior_tools,
                )
                _, _, dec_a = engine.evaluate_rules(ctx_a, ver_a.rules)
                _, _, dec_b = engine.evaluate_rules(ctx_b, ver_b.rules)
                changed = dec_a != dec_b
                if changed:
                    changed_count += 1
                    if dec_b == "BLOCK":
                        newly_blocked += 1
                    elif dec_b == "ALLOW":
                        newly_allowed += 1
                    elif dec_b == "ASK":
                        newly_asked += 1
                rows.append(
                    ReplayRowModel(
                        runId=run_model.id,
                        scenarioTitle=run_model.scenarioTitle,
                        mode=run_model.mode,
                        callId=call.id,
                        tool=call.tool,
                        title=call.title,
                        argsPreview=str(redact(call.arguments))[:140],
                        decisionA=dec_a,
                        decisionB=dec_b,
                        riskA=ctx_a.riskScore,
                        riskB=ctx_b.riskScore,
                        changed=changed,
                    )
                )
                prior_tools.append(call.tool)

        return ReplayResultModel(
            versionA=ver_a.version,
            versionB=ver_b.version,
            versionAId=ver_a.id,
            versionBId=ver_b.id,
            runCount=len(runs),
            contextCount=len(rows),
            changedCount=changed_count,
            newlyBlocked=newly_blocked,
            newlyAllowed=newly_allowed,
            newlyAsked=newly_asked,
            rows=rows,
        )


@router.get("/evaluations", response_model=list[EvaluationReportModel])
def list_evaluations() -> list[EvaluationReportModel]:
    with aegis_session() as db:
        rows = (
            db.execute(
                select(AegisEvaluationResultORM).order_by(desc(AegisEvaluationResultORM.created_at))
            )
            .scalars()
            .all()
        )
        return [_deserialize_eval(r) for r in rows]


@router.get("/evaluations/{eval_id}", response_model=EvaluationReportModel)
def get_evaluation(eval_id: str) -> EvaluationReportModel:
    with aegis_session() as db:
        row = db.get(AegisEvaluationResultORM, eval_id)
        if row is None:
            raise HTTPException(status_code=404, detail="Evaluation report not found.")
        return _deserialize_eval(row)


@router.post("/evaluations", response_model=EvaluationReportModel)
def run_evaluation(request: RunEvaluationRequest) -> EvaluationReportModel:
    orchestrator = _get_orchestrator()
    try:
        with aegis_session() as db:
            return run_evaluation_suite(
                db,
                orchestrator,
                scenario_ids=request.scenarioIds,
                label=request.label,
                enable_e4_probe=request.enableE4Probe,
            )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.get("/settings", response_model=SettingsModel)
def get_settings() -> SettingsModel:
    with aegis_session() as db:
        return _load_settings(db)


@router.put("/settings", response_model=SettingsModel)
def update_settings(settings: SettingsModel) -> SettingsModel:
    with aegis_session() as db:
        return _save_settings(db, settings)


@router.get("/export")
def export_workspace() -> dict[str, Any]:
    runtime = get_agentshield_runtime()
    audit_report = runtime.verify_audit_chain()
    with aegis_session() as db:
        runs_rows = (
            db.execute(select(AegisAgentRunORM).order_by(desc(AegisAgentRunORM.created_at)))
            .scalars()
            .all()
        )
        eval_rows = (
            db.execute(
                select(AegisEvaluationResultORM).order_by(desc(AegisEvaluationResultORM.created_at))
            )
            .scalars()
            .all()
        )
        return {
            "exportedAt": _now_iso(),
            "engine": "AEGIS + AgentShield",
            "agentshieldVersion": AGENTSHIELD_VERSION,
            "policyDigest": runtime.policy_digest,
            "auditReport": audit_report.as_dict() if audit_report else None,
            "settings": _load_settings(db).model_dump(),
            "policy": load_policy_state(db).model_dump(),
            "runs": [deserialize_run(db, r).model_dump() for r in runs_rows],
            "evaluations": [_deserialize_eval(e).model_dump() for e in eval_rows],
        }


@router.post("/reset")
def reset_workspace(
    x_aegis_role: str | None = Header(default=None),
    x_aegis_actor: str | None = Header(default=None),
    x_aegis_token: str | None = Header(default=None),
) -> dict[str, bool]:
    _require_policy_operator(x_aegis_role, x_aegis_actor, x_aegis_token)
    with aegis_session() as db:
        _delete_runs_and_evals(db)
        db.query(AegisPolicyRuleORM).delete(synchronize_session=False)
        db.query(AegisDelegationGrantORM).delete(synchronize_session=False)
        db.query(AegisPolicyVersionORM).delete(synchronize_session=False)
        db.query(AegisSettingORM).delete(synchronize_session=False)
        db.flush()
        seed_default_policy(db, DEFAULT_RULES, DEFAULT_DELEGATIONS)
        _save_settings(db, SettingsModel())
    return {"ok": True}
