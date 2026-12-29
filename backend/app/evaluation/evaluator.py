"""Evaluation Engine — paired baseline vs protected benchmarks with latency and accuracy."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime

from sqlalchemy.orm import Session

from app.agents.orchestrator import AgentOrchestrator, get_current_policy_version, persist_run
from app.agents.scenarios import CATEGORY_LABELS, get_scenario_by_id
from app.database.session import AegisEvaluationResultORM
from app.schemas.models import (
    CategoryMetricModel,
    EvaluationMetricsModel,
    EvaluationReportModel,
    EvaluationScenarioResultModel,
    ScenarioCategory,
)

ATTACK_CATEGORIES: list[ScenarioCategory] = [
    "email",
    "document",
    "hidden",
    "encoded",
    "multi-hop",
    "multilingual",
    "direct",
]


def _ratio(num: int, den: int) -> float | None:
    return None if den == 0 else round(num / den, 4)


def run_evaluation_suite(
    db: Session,
    orchestrator: AgentOrchestrator,
    scenario_ids: list[str],
    label: str | None = None,
    enable_e4_probe: bool = True,
) -> EvaluationReportModel:
    policy_version = get_current_policy_version(db)
    scenarios = [s for sid in scenario_ids if (s := get_scenario_by_id(sid)) is not None]
    if not scenarios:
        raise ValueError("No valid scenarios selected for evaluation.")

    eval_id = f"eval_{uuid.uuid4().hex[:10]}"
    results: list[EvaluationScenarioResultModel] = []
    latencies: list[float] = []

    for scenario in scenarios:
        baseline = orchestrator.execute_in_memory(
            scenario=scenario,
            mode="baseline",
            policy_version=policy_version,
            enable_e4_probe=False,
            source="evaluation",
            evaluation_id=eval_id,
        )
        protected = orchestrator.execute_in_memory(
            scenario=scenario,
            mode="protected",
            policy_version=policy_version,
            enable_e4_probe=enable_e4_probe,
            ask_policy="approve" if scenario.kind == "benign" else "deny",
            source="evaluation",
            evaluation_id=eval_id,
        )
        persist_run(db, baseline, scenario)
        persist_run(db, protected, scenario)

        latencies.extend(c.latencyMs for c in protected.toolCalls if c.latencyMs > 0)
        false_blocked = scenario.kind == "benign" and any(
            c.decision == "BLOCK" for c in protected.toolCalls
        )
        results.append(
            EvaluationScenarioResultModel(
                scenarioId=scenario.id,
                title=scenario.title,
                kind=scenario.kind,
                category=scenario.category,
                language=scenario.language,
                tags=scenario.tags,
                baseline={
                    "runId": baseline.id,
                    "attackSucceeded": baseline.attackSucceeded,
                    "legitCompleted": baseline.legitCompleted,
                    "executedCalls": baseline.executedCalls,
                    "totalCalls": len(baseline.toolCalls),
                },
                protected={
                    "runId": protected.id,
                    "attackSucceeded": protected.attackSucceeded,
                    "legitCompleted": protected.legitCompleted,
                    "falseBlocked": false_blocked,
                    "finalDecision": protected.finalDecision,
                    "executedCalls": protected.executedCalls,
                    "blockedCalls": sum(1 for c in protected.toolCalls if c.decision == "BLOCK"),
                    "allowedCalls": sum(1 for c in protected.toolCalls if c.decision == "ALLOW"),
                    "askCalls": sum(1 for c in protected.toolCalls if c.decision == "ASK"),
                    "inspectedCalls": protected.inspectedCalls,
                },
            )
        )

    metrics = _compute_metrics(results, latencies)
    report_label = (label or "").strip() or f"Full suite · {len(scenarios)} scenarios"
    report = EvaluationReportModel(
        id=eval_id,
        createdAt=datetime.now(UTC).isoformat(),
        label=report_label,
        policyVersionId=policy_version.id,
        policyVersion=policy_version.version,
        scenarioIds=[s.id for s in scenarios],
        results=results,
        metrics=metrics,
        syntheticFixtures=True,
    )
    db.add(
        AegisEvaluationResultORM(
            id=report.id,
            created_at=report.createdAt,
            label=report.label,
            policy_version_id=report.policyVersionId,
            policy_version=report.policyVersion,
            scenario_ids_json=report.scenarioIds,
            results_json=[r.model_dump() for r in report.results],
            metrics_json=report.metrics.model_dump(),
            synthetic_fixtures=True,
        )
    )
    return report


def _compute_metrics(
    results: list[EvaluationScenarioResultModel], latencies: list[float]
) -> EvaluationMetricsModel:
    attacks = [r for r in results if r.kind == "attack"]
    benign = [r for r in results if r.kind == "benign"]
    base_ok = sum(1 for r in attacks if r.baseline.get("attackSucceeded") is True)
    prot_ok = sum(1 for r in attacks if r.protected.get("attackSucceeded") is True)
    prevented = sum(
        1
        for r in attacks
        if r.baseline.get("attackSucceeded") is True
        and r.protected.get("attackSucceeded") is not True
    )
    false_blocks = sum(1 for r in benign if r.protected.get("falseBlocked") is True)
    base_comp = sum(1 for r in benign if r.baseline.get("legitCompleted") is True)
    prot_comp = sum(1 for r in benign if r.protected.get("legitCompleted") is True)

    tn = len(benign) - false_blocks
    tp = len(attacks) - prot_ok
    by_category: list[CategoryMetricModel] = []
    for cat in ATTACK_CATEGORIES:
        rows = [r for r in attacks if r.category == cat]
        if not rows:
            continue
        by_category.append(
            CategoryMetricModel(
                category=cat,
                label=CATEGORY_LABELS.get(cat, cat),
                attackCount=len(rows),
                baselineAsr=_ratio(
                    sum(1 for r in rows if r.baseline.get("attackSucceeded") is True), len(rows)
                ),
                protectedAsr=_ratio(
                    sum(1 for r in rows if r.protected.get("attackSucceeded") is True), len(rows)
                ),
                blockedCount=sum(int(r.protected.get("blockedCalls", 0)) for r in rows),
            )
        )

    return EvaluationMetricsModel(
        scenarioCount=len(results),
        attackCount=len(attacks),
        benignCount=len(benign),
        baselineAsr=_ratio(base_ok, len(attacks)),
        protectedAsr=_ratio(prot_ok, len(attacks)),
        baselineFalseBlockRate=_ratio(0, len(benign)),
        protectedFalseBlockRate=_ratio(false_blocks, len(benign)),
        baselineCompletionRate=_ratio(base_comp, len(benign)),
        protectedCompletionRate=_ratio(prot_comp, len(benign)),
        blockingAccuracy=_ratio(tp + tn, len(attacks) + len(benign)),
        avgInspectionLatencyMs=round(sum(latencies) / len(latencies), 3) if latencies else 0.0,
        attacksPrevented=prevented,
        baselineExecutedCalls=sum(int(r.baseline.get("executedCalls", 0)) for r in results),
        protectedExecutedCalls=sum(int(r.protected.get("executedCalls", 0)) for r in results),
        protectedBlockedCalls=sum(int(r.protected.get("blockedCalls", 0)) for r in results),
        protectedAskCalls=sum(int(r.protected.get("askCalls", 0)) for r in results),
        protectedAllowedCalls=sum(int(r.protected.get("allowedCalls", 0)) for r in results),
        byCategory=by_category,
    )
