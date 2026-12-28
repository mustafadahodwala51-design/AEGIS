"""HTTP router mounted at /api/v1/aegis.

Strict layering: HTTP validation, auth dependencies, and error mapping only.
Workflows live in `open_webui.aegis.services`.
"""

from __future__ import annotations

import uuid
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from loguru import logger
from open_webui.aegis.api.deps import get_aegis_admin_user, get_aegis_user
from open_webui.aegis.schemas import (
    AegisActorResponse,
    AegisAdminProbeResponse,
    AegisHealthResponse,
    ExportDataSchema,
    InspectRequest,
    PolicyStateSchema,
    PolicyVersionSchema,
    ReplayRequest,
    ResolveApprovalRequest,
    RunEvaluationRequest,
    RunScenarioRequest,
    SavePolicyRevisionRequest,
    SettingsSchema,
    StatusResponse,
)
from open_webui.aegis.services import evaluations as eval_service
from open_webui.aegis.services import policy as policy_service
from open_webui.aegis.services import runs as runs_service
from open_webui.aegis.services import settings as settings_service
from open_webui.aegis.services.health import get_actor_capabilities, get_health_status
from open_webui.aegis.services.runs import AegisConflictError, AegisNotFoundError, AegisValidationError
from open_webui.internal.db import get_async_session
from open_webui.models.users import UserModel
from open_webui.utils.audit import AuditLogEntry, AuditLogger
from sqlalchemy.ext.asyncio import AsyncSession

router = APIRouter()
_audit = AuditLogger(logger)


def _record_admin_audit(request: Request, user: UserModel, action: str, detail: dict[str, Any] | None = None) -> None:
    try:
        _audit.write(
            AuditLogEntry(
                id=str(uuid.uuid4()),
                user=user.model_dump(include={'id', 'name', 'email', 'role'}),
                audit_level='METADATA',
                verb=request.method,
                request_uri=str(request.url),
                source_ip=request.client.host if request.client else None,
                user_agent=request.headers.get('user-agent'),
            ),
            extra={'event': f'aegis.{action}', **(detail or {})},
        )
    except Exception:
        logger.debug('AEGIS audit write skipped for action=%s', action)


def _map_domain_error(exc: Exception) -> HTTPException:
    if isinstance(exc, AegisNotFoundError):
        return HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc))
    if isinstance(exc, AegisConflictError):
        return HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(exc))
    if isinstance(exc, AegisValidationError):
        return HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc))
    raise exc


# --- Health & actor info ---


@router.get('/health', response_model=AegisHealthResponse)
async def aegis_health() -> AegisHealthResponse:
    """Public liveness check for the AEGIS dashboard backend."""
    return get_health_status()


@router.get('/me', response_model=AegisActorResponse)
async def aegis_me(user: UserModel = Depends(get_aegis_user)) -> AegisActorResponse:
    """Return the authenticated caller and AEGIS capabilities."""
    return get_actor_capabilities(
        user_id=user.id,
        email=user.email,
        name=user.name,
        role=user.role,
    )


@router.get('/admin/check', response_model=AegisAdminProbeResponse)
async def aegis_admin_check(user: UserModel = Depends(get_aegis_admin_user)) -> AegisAdminProbeResponse:
    """Admin-only authorization probe."""
    return AegisAdminProbeResponse(status='ok', role=user.role)


# --- Scenarios ---


@router.get('/scenarios')
async def list_scenarios(user: UserModel = Depends(get_aegis_user)) -> list[dict[str, Any]]:
    """Return all built-in simulated scenarios."""
    return runs_service.get_all_scenarios()


# --- Policy & Delegations (Section 3) ---


@router.get('/policy', response_model=PolicyStateSchema)
async def get_policy(
    user: UserModel = Depends(get_aegis_user),
    db: AsyncSession = Depends(get_async_session),
) -> dict[str, Any]:
    return await policy_service.ensure_policy_state(db)


@router.post('/policy/revisions', response_model=PolicyVersionSchema)
async def save_policy_revision(
    request: Request,
    payload: SavePolicyRevisionRequest,
    user: UserModel = Depends(get_aegis_admin_user),
    db: AsyncSession = Depends(get_async_session),
) -> dict[str, Any]:
    version = await policy_service.save_policy_revision(
        db,
        rules=[r.model_dump() for r in payload.rules],
        delegations=[d.model_dump() for d in payload.delegations],
        note=payload.note,
        actor_id=user.id,
    )
    _record_admin_audit(request, user, 'policy.revision', {'version': version['version'], 'version_id': version['id']})
    return version


@router.post('/policy/restore-default', response_model=PolicyVersionSchema)
async def restore_default_policy(
    request: Request,
    user: UserModel = Depends(get_aegis_admin_user),
    db: AsyncSession = Depends(get_async_session),
) -> dict[str, Any]:
    version = await policy_service.restore_default_policy(db, actor_id=user.id)
    _record_admin_audit(request, user, 'policy.restore_default', {'version': version['version']})
    return version


# --- Inspection, runs & approvals (Section 5) ---


@router.post('/inspect')
async def inspect_tool_call(
    payload: InspectRequest,
    user: UserModel = Depends(get_aegis_user),
    db: AsyncSession = Depends(get_async_session),
) -> dict[str, Any]:
    try:
        return await runs_service.inspect_payload(
            db,
            tool=payload.tool,
            arguments=payload.arguments,
            sources=[s.model_dump() for s in payload.sources],
            policy_version_id=payload.policyVersionId,
            counterfactual=payload.counterfactual,
        )
    except (AegisNotFoundError, AegisConflictError, AegisValidationError) as exc:
        raise _map_domain_error(exc) from exc


@router.get('/runs')
async def list_runs(
    limit: int = Query(default=200, ge=1, le=500),
    user: UserModel = Depends(get_aegis_user),
    db: AsyncSession = Depends(get_async_session),
) -> list[dict[str, Any]]:
    return await runs_service.get_runs(db, limit=limit)


@router.get('/runs/{run_id}')
async def get_run(
    run_id: str,
    user: UserModel = Depends(get_aegis_user),
    db: AsyncSession = Depends(get_async_session),
) -> dict[str, Any]:
    try:
        return await runs_service.get_run(db, run_id)
    except AegisNotFoundError as exc:
        raise _map_domain_error(exc) from exc


@router.post('/runs')
async def create_run(
    payload: RunScenarioRequest,
    user: UserModel = Depends(get_aegis_user),
    db: AsyncSession = Depends(get_async_session),
) -> dict[str, Any]:
    try:
        return await runs_service.run_and_save_scenario(
            db,
            scenario_id=payload.scenarioId,
            scenario=payload.scenario,
            mode=payload.mode,
            policy_version_id=payload.policyVersionId,
            counterfactual=payload.counterfactual,
            actor_id=user.id,
        )
    except (AegisNotFoundError, AegisConflictError, AegisValidationError) as exc:
        raise _map_domain_error(exc) from exc


@router.post('/runs/{run_id}/approval')
async def resolve_approval(
    request: Request,
    run_id: str,
    payload: ResolveApprovalRequest,
    user: UserModel = Depends(get_aegis_admin_user),
    db: AsyncSession = Depends(get_async_session),
) -> dict[str, Any]:
    try:
        updated = await runs_service.resolve_pending_approval(
            db,
            run_id=run_id,
            approve=payload.approve,
            actor_id=user.id,
        )
    except (AegisNotFoundError, AegisConflictError, AegisValidationError) as exc:
        raise _map_domain_error(exc) from exc
    _record_admin_audit(request, user, 'run.approval', {'run_id': run_id, 'approve': payload.approve})
    return updated


# --- Evaluations & replay (Section 6) ---


@router.get('/evaluations')
async def list_evaluations(
    limit: int = Query(default=20, ge=1, le=100),
    user: UserModel = Depends(get_aegis_user),
    db: AsyncSession = Depends(get_async_session),
) -> list[dict[str, Any]]:
    return await eval_service.get_evaluations(db, limit=limit)


@router.post('/evaluations')
async def create_evaluation(
    payload: RunEvaluationRequest,
    user: UserModel = Depends(get_aegis_user),
    db: AsyncSession = Depends(get_async_session),
) -> dict[str, Any]:
    try:
        return await eval_service.run_and_save_evaluation(
            db,
            scenario_ids=payload.scenarioIds,
            policy_version_id=payload.policyVersionId,
            label=payload.label,
            actor_id=user.id,
        )
    except (AegisNotFoundError, AegisConflictError, AegisValidationError) as exc:
        raise _map_domain_error(exc) from exc


@router.post('/policy/replay')
async def replay_policy_versions(
    payload: ReplayRequest,
    user: UserModel = Depends(get_aegis_user),
    db: AsyncSession = Depends(get_async_session),
) -> dict[str, Any]:
    try:
        return await eval_service.replay_policies(
            db,
            version_a_id=payload.versionAId,
            version_b_id=payload.versionBId,
        )
    except (AegisNotFoundError, AegisConflictError, AegisValidationError) as exc:
        raise _map_domain_error(exc) from exc


# --- Settings & data management (Section 7) ---


@router.get('/settings', response_model=SettingsSchema)
async def get_settings(
    user: UserModel = Depends(get_aegis_user),
    db: AsyncSession = Depends(get_async_session),
) -> dict[str, Any]:
    return await settings_service.get_settings(db)


@router.put('/settings', response_model=SettingsSchema)
async def update_settings(
    request: Request,
    payload: SettingsSchema,
    user: UserModel = Depends(get_aegis_admin_user),
    db: AsyncSession = Depends(get_async_session),
) -> dict[str, Any]:
    updated = await settings_service.save_settings(db, settings=payload.model_dump(), actor_id=user.id)
    _record_admin_audit(request, user, 'settings.update')
    return updated


@router.get('/export', response_model=ExportDataSchema)
async def export_data(
    request: Request,
    user: UserModel = Depends(get_aegis_admin_user),
    db: AsyncSession = Depends(get_async_session),
) -> dict[str, Any]:
    _record_admin_audit(request, user, 'data.export')
    return await settings_service.export_all_data(db)


@router.delete('/runs', response_model=StatusResponse)
async def clear_runs(
    request: Request,
    user: UserModel = Depends(get_aegis_admin_user),
    db: AsyncSession = Depends(get_async_session),
) -> StatusResponse:
    await settings_service.clear_run_history(db)
    _record_admin_audit(request, user, 'runs.clear')
    return StatusResponse(status='ok', detail='Run history cleared.')


@router.post('/reset', response_model=StatusResponse)
async def reset_all(
    request: Request,
    user: UserModel = Depends(get_aegis_admin_user),
    db: AsyncSession = Depends(get_async_session),
) -> StatusResponse:
    await settings_service.reset_all_data(db)
    _record_admin_audit(request, user, 'data.reset')
    return StatusResponse(status='ok', detail='All AEGIS dashboard data reset.')
