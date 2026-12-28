"""Database repository for AEGIS evaluation benchmark reports."""

from __future__ import annotations

from typing import Any

from open_webui.aegis.models import AegisEvaluationReport
from sqlalchemy import delete, select
from sqlalchemy.ext.asyncio import AsyncSession


def _serialize_report(r: AegisEvaluationReport) -> dict[str, Any]:
    return {
        'id': r.id,
        'createdAt': r.created_at,
        'label': r.label,
        'policyVersionId': r.policy_version_id,
        'policyVersion': r.policy_version,
        'scenarioIds': r.scenario_ids,
        'results': r.results,
        'metrics': r.metrics,
    }


async def save_evaluation_report(
    db: AsyncSession,
    report: dict[str, Any],
    *,
    created_by: str | None = None,
) -> dict[str, Any]:
    row = AegisEvaluationReport(
        id=report['id'],
        created_at=report['createdAt'],
        label=report['label'],
        policy_version_id=report['policyVersionId'],
        policy_version=int(report['policyVersion']),
        scenario_ids=report['scenarioIds'],
        results=report['results'],
        metrics=report['metrics'],
        created_by=created_by,
    )
    db.add(row)
    await db.commit()
    return _serialize_report(row)


async def list_evaluation_reports(db: AsyncSession, *, limit: int = 20) -> list[dict[str, Any]]:
    rows = (
        await db.execute(
            select(AegisEvaluationReport)
            .order_by(AegisEvaluationReport.created_at.desc())
            .limit(limit)
        )
    ).scalars().all()
    return [_serialize_report(r) for r in rows]


async def clear_all_evaluations(db: AsyncSession) -> None:
    await db.execute(delete(AegisEvaluationReport))
    await db.commit()
