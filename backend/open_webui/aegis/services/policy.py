"""Policy versioning and delegation workflows."""

from __future__ import annotations

import uuid
from typing import Any

from open_webui.aegis.engine import DEFAULT_DELEGATIONS, DEFAULT_RULES, create_default_policy_version, deep_clone
from open_webui.aegis.engine.inspector import utc_now_iso
from open_webui.aegis.repositories import policy as policy_repo
from sqlalchemy.ext.asyncio import AsyncSession


async def ensure_policy_state(db: AsyncSession) -> dict[str, Any]:
    versions = await policy_repo.list_policy_versions(db)
    if not versions:
        default_v1 = create_default_policy_version()
        created = await policy_repo.create_policy_version(
            db,
            version_id=default_v1['id'],
            version=default_v1['version'],
            created_at=default_v1['createdAt'],
            note=default_v1['note'],
            rules=default_v1['rules'],
            delegations=default_v1['delegations'],
            created_by='system',
        )
        return {'currentVersionId': created['id'], 'versions': [created]}
    current_id = await policy_repo.get_current_version_id(db) or versions[-1]['id']
    return {'currentVersionId': current_id, 'versions': versions}


async def get_policy_version_or_current(db: AsyncSession, version_id: str | None) -> dict[str, Any] | None:
    state = await ensure_policy_state(db)
    target_id = version_id or state['currentVersionId']
    for version in state['versions']:
        if version['id'] == target_id:
            return version
    return None


async def save_policy_revision(
    db: AsyncSession,
    *,
    rules: list[dict[str, Any]],
    delegations: list[dict[str, Any]],
    note: str,
    actor_id: str,
) -> dict[str, Any]:
    await ensure_policy_state(db)
    next_num = await policy_repo.get_next_version_number(db)
    now = utc_now_iso()
    version_id = f'pol_v{next_num}_{uuid.uuid4().hex[:8]}'
    normalized_delegations = []
    for d in delegations:
        normalized_delegations.append({**d, 'createdAt': d.get('createdAt') or now})
    return await policy_repo.create_policy_version(
        db,
        version_id=version_id,
        version=next_num,
        created_at=now,
        note=(note or '').strip() or f'Policy revision v{next_num}',
        rules=deep_clone(rules),
        delegations=deep_clone(normalized_delegations),
        created_by=actor_id,
    )


async def restore_default_policy(db: AsyncSession, *, actor_id: str) -> dict[str, Any]:
    return await save_policy_revision(
        db,
        rules=deep_clone(DEFAULT_RULES),
        delegations=deep_clone(DEFAULT_DELEGATIONS),
        note='Restored default baseline policy',
        actor_id=actor_id,
    )
