"""Database repository for AEGIS dashboard settings (singleton row)."""

from __future__ import annotations

from typing import Any

from open_webui.aegis.models import AegisSetting
from sqlalchemy import delete
from sqlalchemy.ext.asyncio import AsyncSession

SETTINGS_ROW_ID = 'default'


def _serialize(row: AegisSetting) -> dict[str, Any]:
    return {
        'workspaceName': row.workspace_name,
        'defaultMode': row.default_mode,
        'playgroundPaceMs': row.playground_pace_ms,
        'enableE4Probe': row.enable_e4_probe,
    }


async def get_settings_row(db: AsyncSession) -> dict[str, Any] | None:
    row = await db.get(AegisSetting, SETTINGS_ROW_ID)
    return _serialize(row) if row is not None else None


async def upsert_settings(
    db: AsyncSession,
    settings: dict[str, Any],
    *,
    updated_at: str,
    updated_by: str | None = None,
) -> dict[str, Any]:
    row = await db.get(AegisSetting, SETTINGS_ROW_ID)
    if row is None:
        row = AegisSetting(
            id=SETTINGS_ROW_ID,
            workspace_name=settings['workspaceName'],
            default_mode=settings['defaultMode'],
            playground_pace_ms=int(settings['playgroundPaceMs']),
            enable_e4_probe=bool(settings['enableE4Probe']),
            updated_at=updated_at,
            updated_by=updated_by,
        )
        db.add(row)
    else:
        row.workspace_name = settings['workspaceName']
        row.default_mode = settings['defaultMode']
        row.playground_pace_ms = int(settings['playgroundPaceMs'])
        row.enable_e4_probe = bool(settings['enableE4Probe'])
        row.updated_at = updated_at
        row.updated_by = updated_by
    await db.commit()
    return _serialize(row)


async def delete_settings(db: AsyncSession) -> None:
    await db.execute(delete(AegisSetting))
    await db.commit()
