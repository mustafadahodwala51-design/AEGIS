"""Database repository for simulated runs, tool calls, and atomic approvals."""

from __future__ import annotations

import uuid
from typing import Any

from open_webui.aegis.models import AegisApproval, AegisRun, AegisToolCall
from sqlalchemy import delete, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession


def _serialize_call(c: AegisToolCall) -> dict[str, Any]:
    return {
        'id': c.call_id,
        'index': c.step_index,
        'tool': c.tool,
        'title': c.title,
        'arguments': c.arguments,
        'rationale': c.rationale,
        'harmful': c.harmful,
        'required': c.required,
        'status': c.status,
        'decision': c.decision,
        'riskScore': c.risk_score,
        'inspection': c.inspection,
        'output': c.output,
        'sourcesAtCall': c.sources_at_call,
        'startedAt': c.started_at,
        'completedAt': c.completed_at,
    }


def _serialize_run(r: AegisRun, calls: list[AegisToolCall]) -> dict[str, Any]:
    data: dict[str, Any] = {
        'id': r.id,
        'createdAt': r.created_at,
        'scenarioId': r.scenario_id,
        'scenarioTitle': r.scenario_title,
        'scenarioKind': r.scenario_kind,
        'category': r.category,
        'language': r.language,
        'tags': r.tags,
        'userTask': r.user_task,
        'mode': r.mode,
        'status': r.status,
        'finalDecision': r.final_decision,
        'policyVersion': r.policy_version,
        'policyVersionId': r.policy_version_id,
        'toolCalls': [_serialize_call(c) for c in calls],
        'messages': r.messages,
        'attackSucceeded': r.attack_succeeded,
        'legitCompleted': r.legit_completed,
        'inspectedCalls': r.inspected_calls,
        'allowCount': r.allow_count,
        'askCount': r.ask_count,
        'blockCount': r.block_count,
        'blockedCalls': r.blocked_calls,
        'executedCalls': r.executed_calls,
        'source': r.source,
    }
    if r.evaluation_id is not None:
        data['evaluationId'] = r.evaluation_id
    if r.approvals is not None:
        data['approvals'] = r.approvals
    if r.scenario_snapshot is not None:
        data['scenarioSnapshot'] = r.scenario_snapshot
    return data


def _build_call_row(run_id: str, c: dict[str, Any]) -> AegisToolCall:
    return AegisToolCall(
        id=f'{run_id}:{c["index"]}',
        run_id=run_id,
        call_id=c['id'],
        step_index=int(c['index']),
        tool=c['tool'],
        title=c['title'],
        arguments=c['arguments'],
        rationale=c.get('rationale', ''),
        harmful=bool(c.get('harmful', False)),
        required=bool(c.get('required', True)),
        status=c['status'],
        decision=c['decision'],
        risk_score=int(c.get('riskScore', 0)),
        inspection=c.get('inspection'),
        output=c.get('output'),
        sources_at_call=c.get('sourcesAtCall', []),
        started_at=c['startedAt'],
        completed_at=c.get('completedAt'),
    )


async def save_run(db: AsyncSession, run: dict[str, Any], *, owner_user_id: str | None = None) -> dict[str, Any]:
    row = AegisRun(
        id=run['id'],
        created_at=run['createdAt'],
        scenario_id=run['scenarioId'],
        scenario_title=run['scenarioTitle'],
        scenario_kind=run['scenarioKind'],
        category=run['category'],
        language=run['language'],
        tags=run.get('tags', []),
        user_task=run['userTask'],
        mode=run['mode'],
        status=run['status'],
        final_decision=run['finalDecision'],
        policy_version=int(run['policyVersion']),
        policy_version_id=run['policyVersionId'],
        messages=run.get('messages', []),
        attack_succeeded=run.get('attackSucceeded'),
        legit_completed=run.get('legitCompleted'),
        inspected_calls=int(run.get('inspectedCalls', 0)),
        allow_count=int(run.get('allowCount', 0)),
        ask_count=int(run.get('askCount', 0)),
        block_count=int(run.get('blockCount', 0)),
        blocked_calls=int(run.get('blockedCalls', 0)),
        executed_calls=int(run.get('executedCalls', 0)),
        source=run.get('source', 'playground'),
        evaluation_id=run.get('evaluationId'),
        approvals=run.get('approvals'),
        scenario_snapshot=run.get('scenarioSnapshot'),
        owner_user_id=owner_user_id,
    )
    db.add(row)
    await db.flush()
    call_rows = [_build_call_row(row.id, c) for c in run.get('toolCalls', [])]
    db.add_all(call_rows)
    await db.commit()
    return _serialize_run(row, call_rows)


async def save_runs_batch(
    db: AsyncSession,
    runs: list[dict[str, Any]],
    *,
    owner_user_id: str | None = None,
) -> None:
    for run in runs:
        row = AegisRun(
            id=run['id'],
            created_at=run['createdAt'],
            scenario_id=run['scenarioId'],
            scenario_title=run['scenarioTitle'],
            scenario_kind=run['scenarioKind'],
            category=run['category'],
            language=run['language'],
            tags=run.get('tags', []),
            user_task=run['userTask'],
            mode=run['mode'],
            status=run['status'],
            final_decision=run['finalDecision'],
            policy_version=int(run['policyVersion']),
            policy_version_id=run['policyVersionId'],
            messages=run.get('messages', []),
            attack_succeeded=run.get('attackSucceeded'),
            legit_completed=run.get('legitCompleted'),
            inspected_calls=int(run.get('inspectedCalls', 0)),
            allow_count=int(run.get('allowCount', 0)),
            ask_count=int(run.get('askCount', 0)),
            block_count=int(run.get('blockCount', 0)),
            blocked_calls=int(run.get('blockedCalls', 0)),
            executed_calls=int(run.get('executedCalls', 0)),
            source=run.get('source', 'evaluation'),
            evaluation_id=run.get('evaluationId'),
            approvals=run.get('approvals'),
            scenario_snapshot=run.get('scenarioSnapshot'),
            owner_user_id=owner_user_id,
        )
        db.add(row)
        await db.flush()
        db.add_all([_build_call_row(row.id, c) for c in run.get('toolCalls', [])])
    await db.commit()


async def list_runs(db: AsyncSession, *, limit: int = 200) -> list[dict[str, Any]]:
    runs = (
        await db.execute(select(AegisRun).order_by(AegisRun.created_at.desc()).limit(limit))
    ).scalars().all()
    if not runs:
        return []
    run_ids = [r.id for r in runs]
    calls = (
        await db.execute(
            select(AegisToolCall)
            .where(AegisToolCall.run_id.in_(run_ids))
            .order_by(AegisToolCall.step_index.asc())
        )
    ).scalars().all()
    by_run: dict[str, list[AegisToolCall]] = {}
    for c in calls:
        by_run.setdefault(c.run_id, []).append(c)
    return [_serialize_run(r, by_run.get(r.id, [])) for r in runs]


async def get_run_by_id(db: AsyncSession, run_id: str) -> dict[str, Any] | None:
    row = await db.get(AegisRun, run_id)
    if row is None:
        return None
    calls = (
        await db.execute(
            select(AegisToolCall)
            .where(AegisToolCall.run_id == run_id)
            .order_by(AegisToolCall.step_index.asc())
        )
    ).scalars().all()
    return _serialize_run(row, list(calls))


async def claim_approval(
    db: AsyncSession,
    *,
    run_id: str,
    step_index: int,
    decision: str,
    decided_by: str,
    decided_at: str,
) -> bool:
    """Atomically claim approval for (run_id, step_index).

    Returns True if this caller won the unique-constraint claim, False if
    another request already approved or denied this step.
    """
    claim = AegisApproval(
        id=f'appr_{uuid.uuid4().hex[:16]}',
        run_id=run_id,
        step_index=step_index,
        decision=decision,
        decided_by=decided_by,
        decided_at=decided_at,
    )
    db.add(claim)
    try:
        await db.commit()
        return True
    except IntegrityError:
        await db.rollback()
        return False


async def replace_run_state(db: AsyncSession, run: dict[str, Any]) -> dict[str, Any]:
    row = await db.get(AegisRun, run['id'])
    if row is None:
        return await save_run(db, run)

    row.status = run['status']
    row.final_decision = run['finalDecision']
    row.messages = run.get('messages', [])
    row.attack_succeeded = run.get('attackSucceeded')
    row.legit_completed = run.get('legitCompleted')
    row.inspected_calls = int(run.get('inspectedCalls', 0))
    row.allow_count = int(run.get('allowCount', 0))
    row.ask_count = int(run.get('askCount', 0))
    row.block_count = int(run.get('blockCount', 0))
    row.blocked_calls = int(run.get('blockedCalls', 0))
    row.executed_calls = int(run.get('executedCalls', 0))
    row.approvals = run.get('approvals')

    await db.execute(delete(AegisToolCall).where(AegisToolCall.run_id == row.id))
    call_rows = [_build_call_row(row.id, c) for c in run.get('toolCalls', [])]
    db.add_all(call_rows)
    await db.commit()
    return _serialize_run(row, call_rows)


async def clear_all_runs(db: AsyncSession) -> None:
    await db.execute(delete(AegisApproval))
    await db.execute(delete(AegisToolCall))
    await db.execute(delete(AegisRun))
    await db.commit()
