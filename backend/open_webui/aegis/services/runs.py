"""Inspection, simulated run execution, and atomic approval resume workflows."""

from __future__ import annotations

import logging
import uuid
from typing import Any

from open_webui.aegis.engine import (
    execute_scenario,
    get_scenario_by_id,
    inspect_call,
    list_scenarios,
    resume_paused_run,
)
from open_webui.aegis.engine.inspector import utc_now_iso
from open_webui.aegis.repositories import runs as runs_repo
from open_webui.aegis.services import policy as policy_service
from sqlalchemy.ext.asyncio import AsyncSession

log = logging.getLogger(__name__)


class AegisNotFoundError(Exception):
    pass


class AegisConflictError(Exception):
    pass


class AegisValidationError(Exception):
    pass


def _fail_closed_inspection(
    *,
    tool: str,
    policy_version: dict[str, Any],
    error_type: str,
) -> dict[str, Any]:
    """Never return ALLOW when the inspection engine raises an error."""
    return {
        'decision': 'BLOCK',
        'riskScore': 100,
        'explanation': (
            f'AEGIS failed closed ({error_type}) while inspecting tool "{tool}". '
            'Execution is blocked until the policy engine recovers.'
        ),
        'winnerRuleId': '__engine_fail_closed__',
        'winnerRuleName': 'Fail-closed engine guard',
        'ruleMatches': [],
        'checks': [
            {'id': 'integrity', 'name': 'Integrity', 'status': 'fail', 'detail': 'Inspection engine error.'},
            {'id': 'confidentiality', 'name': 'Confidentiality', 'status': 'fail', 'detail': 'Inspection engine error.'},
            {'id': 'authorization', 'name': 'Authorization', 'status': 'fail', 'detail': 'Fail-closed guard blocked call.'},
            {'id': 'provenance', 'name': 'Provenance', 'status': 'fail', 'detail': 'Inspection engine error.'},
        ],
        'context': {
            'tool': tool,
            'argsText': '',
            'argumentPaths': [],
            'destination': [],
            'emails': [],
            'hosts': [],
            'paths': [],
            'provenance': [],
            'sourceInfluence': [],
            'maxUntrustedInfluence': 0,
            'dominantUntrustedSource': None,
            'evidenceLevels': [],
            'sourceKinds': [],
            'sensitive': [],
            'sensitiveCategories': [],
            'userInstructed': False,
            'isEgress': False,
            'isExternal': False,
            'isDestructive': False,
            'bulkExport': False,
            'pathTraversal': False,
            'injectionInUntrusted': False,
            'untrustedInjectionSources': [],
            'delegationMatch': False,
            'matchedDelegation': None,
            'riskScore': 100,
        },
        'counterfactuals': [],
        'policyVersion': policy_version['version'],
        'policyVersionId': policy_version['id'],
    }


def safe_inspect_call(
    *,
    tool: str,
    args: dict[str, Any],
    sources: list[dict[str, Any]],
    policy_version: dict[str, Any],
    counterfactual: bool = True,
) -> dict[str, Any]:
    """Run pure inspection with fail-closed BLOCK on any unexpected error."""
    try:
        return inspect_call(
            tool=tool,
            args=args,
            sources=sources,
            rules=policy_version['rules'],
            delegations=policy_version['delegations'],
            policy_version=policy_version['version'],
            policy_version_id=policy_version['id'],
            counterfactual=counterfactual,
        )
    except Exception as exc:
        log.exception('AEGIS inspection engine failed closed for tool=%s', tool)
        return _fail_closed_inspection(tool=tool, policy_version=policy_version, error_type=type(exc).__name__)


def get_all_scenarios() -> list[dict[str, Any]]:
    return list_scenarios()


async def inspect_payload(
    db: AsyncSession,
    *,
    tool: str,
    arguments: dict[str, Any],
    sources: list[dict[str, Any]],
    policy_version_id: str | None,
    counterfactual: bool,
) -> dict[str, Any]:
    version = await policy_service.get_policy_version_or_current(db, policy_version_id)
    if version is None:
        raise AegisNotFoundError('Policy version not found.')
    return safe_inspect_call(
        tool=tool,
        args=arguments,
        sources=sources,
        policy_version=version,
        counterfactual=counterfactual,
    )


async def run_and_save_scenario(
    db: AsyncSession,
    *,
    scenario_id: str | None,
    scenario: dict[str, Any] | None,
    mode: str,
    policy_version_id: str | None,
    counterfactual: bool,
    actor_id: str,
) -> dict[str, Any]:
    resolved_scenario = None
    if scenario_id:
        resolved_scenario = get_scenario_by_id(scenario_id)
        if resolved_scenario is None and scenario is None:
            raise AegisNotFoundError('Scenario not found.')
    if resolved_scenario is None:
        if not scenario or 'id' not in scenario or 'steps' not in scenario or 'userTask' not in scenario:
            raise AegisValidationError('Provide a valid scenarioId or scenario object.')
        resolved_scenario = scenario

    version = await policy_service.get_policy_version_or_current(db, policy_version_id)
    if version is None:
        raise AegisNotFoundError('Policy version not found.')

    run_id = f'run_{uuid.uuid4().hex[:12]}'
    run = execute_scenario(
        scenario=resolved_scenario,
        mode=mode,
        policy_version=version,
        ask_policy='pause',
        counterfactual=counterfactual,
        source='playground',
        run_id=run_id,
    )
    return await runs_repo.save_run(db, run, owner_user_id=actor_id)


async def get_runs(db: AsyncSession, *, limit: int = 200) -> list[dict[str, Any]]:
    return await runs_repo.list_runs(db, limit=limit)


async def get_run(db: AsyncSession, run_id: str) -> dict[str, Any]:
    run = await runs_repo.get_run_by_id(db, run_id)
    if run is None:
        raise AegisNotFoundError('Run not found.')
    return run


async def resolve_pending_approval(
    db: AsyncSession,
    *,
    run_id: str,
    approve: bool,
    actor_id: str,
) -> dict[str, Any]:
    run = await runs_repo.get_run_by_id(db, run_id)
    if run is None:
        raise AegisNotFoundError('Run not found.')

    calls = run.get('toolCalls') or []
    if not calls or calls[-1].get('status') != 'pending_approval':
        raise AegisConflictError('This run has no pending approval request.')

    pending_index = int(calls[-1]['index'])
    # Atomic DB unique-constraint claim prevents concurrent or repeated execution.
    claimed = await runs_repo.claim_approval(
        db,
        run_id=run_id,
        step_index=pending_index,
        decision='approve' if approve else 'deny',
        decided_by=actor_id,
        decided_at=utc_now_iso(),
    )
    if not claimed:
        raise AegisConflictError('This tool call has already been approved or denied.')

    scenario = run.get('scenarioSnapshot') or get_scenario_by_id(run['scenarioId'])
    if scenario is None:
        raise AegisNotFoundError('The original scenario for this run is unavailable.')

    version = await policy_service.get_policy_version_or_current(db, run['policyVersionId'])
    if version is None:
        raise AegisNotFoundError('Policy version not found.')

    updated = resume_paused_run(
        run=run,
        scenario=scenario,
        policy_version=version,
        approve=approve,
        counterfactual=True,
    )
    return await runs_repo.replace_run_state(db, updated)
