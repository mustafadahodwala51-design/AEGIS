"""Evaluation suite and policy replay workflows."""

from __future__ import annotations

from typing import Any

from open_webui.aegis.engine import get_scenario_by_id, replay_policy_comparison, run_evaluation_suite
from open_webui.aegis.repositories import evaluations as eval_repo
from open_webui.aegis.repositories import runs as runs_repo
from open_webui.aegis.services import policy as policy_service
from open_webui.aegis.services.runs import AegisNotFoundError, AegisValidationError
from sqlalchemy.ext.asyncio import AsyncSession


async def get_evaluations(db: AsyncSession, *, limit: int = 20) -> list[dict[str, Any]]:
    return await eval_repo.list_evaluation_reports(db, limit=limit)


async def run_and_save_evaluation(
    db: AsyncSession,
    *,
    scenario_ids: list[str],
    policy_version_id: str | None,
    label: str | None,
    actor_id: str,
) -> dict[str, Any]:
    if not scenario_ids:
        raise AegisValidationError('Select at least one scenario before running the evaluation.')
    unknown = [sid for sid in scenario_ids if get_scenario_by_id(sid) is None]
    if unknown:
        raise AegisValidationError(f'Unknown scenario ID(s): {", ".join(unknown)}')

    version = await policy_service.get_policy_version_or_current(db, policy_version_id)
    if version is None:
        raise AegisNotFoundError('Policy version not found.')

    report, runs = run_evaluation_suite(
        scenario_ids=scenario_ids,
        policy_version=version,
        label=label,
        enable_counterfactual=True,
    )
    await runs_repo.save_runs_batch(db, runs, owner_user_id=actor_id)
    return await eval_repo.save_evaluation_report(db, report, created_by=actor_id)


async def replay_policies(
    db: AsyncSession,
    *,
    version_a_id: str,
    version_b_id: str,
) -> dict[str, Any]:
    state = await policy_service.ensure_policy_state(db)
    by_id = {v['id']: v for v in state['versions']}
    version_a = by_id.get(version_a_id)
    version_b = by_id.get(version_b_id)
    if version_a is None or version_b is None:
        raise AegisNotFoundError('Select two valid policy versions to compare.')
    runs = await runs_repo.list_runs(db, limit=500)
    return replay_policy_comparison(runs, version_a, version_b)
