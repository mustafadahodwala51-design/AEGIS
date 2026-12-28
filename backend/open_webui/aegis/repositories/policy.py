"""Database repository for immutable policy versions and scoped delegations."""

from __future__ import annotations

import uuid
from typing import Any

from open_webui.aegis.models import AegisDelegation, AegisPolicyVersion
from sqlalchemy import func, select, update
from sqlalchemy.ext.asyncio import AsyncSession


def _serialize_version(row: AegisPolicyVersion, delegations: list[AegisDelegation]) -> dict[str, Any]:
    return {
        'id': row.id,
        'version': row.version,
        'createdAt': row.created_at,
        'note': row.note,
        'rules': row.rules,
        'delegations': [
            {
                'id': d.grant_id,
                'label': d.label,
                'tool': d.tool,
                'recipientPattern': d.recipient_pattern,
                'scope': d.scope,
                'purpose': d.purpose,
                'grantedBy': d.granted_by,
                'active': d.active,
                'createdAt': d.created_at,
            }
            for d in delegations
        ],
    }


async def list_policy_versions(db: AsyncSession) -> list[dict[str, Any]]:
    versions = (
        await db.execute(select(AegisPolicyVersion).order_by(AegisPolicyVersion.version.asc()))
    ).scalars().all()
    if not versions:
        return []
    delegations = (
        await db.execute(select(AegisDelegation).order_by(AegisDelegation.created_at.asc()))
    ).scalars().all()
    by_version: dict[str, list[AegisDelegation]] = {}
    for d in delegations:
        by_version.setdefault(d.policy_version_id, []).append(d)
    return [_serialize_version(v, by_version.get(v.id, [])) for v in versions]


async def get_current_version_id(db: AsyncSession) -> str | None:
    row = (
        await db.execute(
            select(AegisPolicyVersion.id)
            .where(AegisPolicyVersion.is_current.is_(True))
            .order_by(AegisPolicyVersion.version.desc())
        )
    ).scalar_one_or_none()
    if row is not None:
        return row
    return (
        await db.execute(select(AegisPolicyVersion.id).order_by(AegisPolicyVersion.version.desc()).limit(1))
    ).scalar_one_or_none()


async def get_policy_version_by_id(db: AsyncSession, version_id: str) -> dict[str, Any] | None:
    row = await db.get(AegisPolicyVersion, version_id)
    if row is None:
        return None
    delegations = (
        await db.execute(
            select(AegisDelegation)
            .where(AegisDelegation.policy_version_id == version_id)
            .order_by(AegisDelegation.created_at.asc())
        )
    ).scalars().all()
    return _serialize_version(row, list(delegations))


async def get_next_version_number(db: AsyncSession) -> int:
    current_max = (await db.execute(select(func.max(AegisPolicyVersion.version)))).scalar_one_or_none()
    return (int(current_max) if current_max is not None else 0) + 1


async def create_policy_version(
    db: AsyncSession,
    *,
    version_id: str,
    version: int,
    created_at: str,
    note: str,
    rules: list[dict[str, Any]],
    delegations: list[dict[str, Any]],
    created_by: str | None = None,
) -> dict[str, Any]:
    await db.execute(update(AegisPolicyVersion).values(is_current=False))
    row = AegisPolicyVersion(
        id=version_id,
        version=version,
        created_at=created_at,
        note=note,
        is_current=True,
        rules=rules,
        created_by=created_by,
    )
    db.add(row)
    await db.flush()

    deleg_rows: list[AegisDelegation] = []
    for d in delegations:
        d_row = AegisDelegation(
            id=f'drow_{uuid.uuid4().hex[:16]}',
            policy_version_id=version_id,
            grant_id=d['id'],
            label=d['label'],
            tool=d['tool'],
            recipient_pattern=d['recipientPattern'],
            scope=d.get('scope', ''),
            purpose=d.get('purpose', ''),
            granted_by=d.get('grantedBy', ''),
            active=bool(d.get('active', True)),
            created_at=d.get('createdAt') or created_at,
        )
        db.add(d_row)
        deleg_rows.append(d_row)

    await db.commit()
    return _serialize_version(row, deleg_rows)


async def delete_all_policies(db: AsyncSession) -> None:
    await db.execute(AegisDelegation.__table__.delete())
    await db.execute(AegisPolicyVersion.__table__.delete())
    await db.commit()
