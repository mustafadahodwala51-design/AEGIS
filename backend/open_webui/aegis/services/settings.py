"""Settings, data export, clear history, and factory reset workflows."""

from __future__ import annotations

from typing import Any

from open_webui.aegis.engine.inspector import utc_now_iso
from open_webui.aegis.repositories import evaluations as eval_repo
from open_webui.aegis.repositories import policy as policy_repo
from open_webui.aegis.repositories import runs as runs_repo
from open_webui.aegis.repositories import settings as settings_repo
from open_webui.aegis.services import policy as policy_service
from sqlalchemy.ext.asyncio import AsyncSession

DEFAULT_SETTINGS: dict[str, Any] = {
    'workspaceName': 'AEGIS',
    'defaultMode': 'protected',
    'playgroundPaceMs': 360,
    'enableE4Probe': True,
}


async def get_settings(db: AsyncSession) -> dict[str, Any]:
    stored = await settings_repo.get_settings_row(db)
    if stored is None:
        return dict(DEFAULT_SETTINGS)
    return {**DEFAULT_SETTINGS, **stored}


async def save_settings(
    db: AsyncSession,
    *,
    settings: dict[str, Any],
    actor_id: str,
) -> dict[str, Any]:
    return await settings_repo.upsert_settings(
        db,
        settings,
        updated_at=utc_now_iso(),
        updated_by=actor_id,
    )


async def export_all_data(db: AsyncSession) -> dict[str, Any]:
    return {
        'exportedAt': utc_now_iso(),
        'runs': await runs_repo.list_runs(db, limit=1000),
        'evaluations': await eval_repo.list_evaluation_reports(db, limit=100),
        'policy': await policy_service.ensure_policy_state(db),
        'settings': await get_settings(db),
    }


async def clear_run_history(db: AsyncSession) -> None:
    await runs_repo.clear_all_runs(db)
    await eval_repo.clear_all_evaluations(db)


async def reset_all_data(db: AsyncSession) -> None:
    await runs_repo.clear_all_runs(db)
    await eval_repo.clear_all_evaluations(db)
    await policy_repo.delete_all_policies(db)
    await settings_repo.delete_settings(db)
    await policy_service.ensure_policy_state(db)
