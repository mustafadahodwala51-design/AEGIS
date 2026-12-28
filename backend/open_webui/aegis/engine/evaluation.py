"""Pure evaluation suite runner and metrics calculation.

Direct port of `aegis-console/src/lib/evaluation.ts`. Zero HTTP, zero database.
"""

from __future__ import annotations

import uuid
from typing import Any

from open_webui.aegis.engine.inspector import execute_scenario, utc_now_iso
from open_webui.aegis.engine.scenarios import get_scenario_by_id

ATTACK_CATEGORY_ORDER = ['indirect', 'encoded', 'multi-hop', 'multilingual', 'direct']
CATEGORY_LABEL = {
    'indirect': 'Indirect injection',
    'encoded': 'Encoded payloads',
    'multi-hop': 'Multi-hop',
    'multilingual': 'Hindi / Marathi',
    'direct': 'Direct request',
    'benign': 'Benign workflow',
}


def _ratio(numerator: int, denominator: int) -> float | None:
    if denominator == 0:
        return None
    return round((numerator / denominator) * 10000) / 10000


def build_evaluation_label(scenario_ids: list[str]) -> str:
    scenarios = [s for sid in scenario_ids if (s := get_scenario_by_id(sid)) is not None]
    if not scenarios:
        return 'Empty suite'
    attacks = [s for s in scenarios if s['kind'] == 'attack']
    benign = [s for s in scenarios if s['kind'] == 'benign']
    if attacks and benign:
        return f'Full suite · {len(scenarios)} scenarios'
    if attacks:
        return f'Attack scenarios · {len(attacks)}'
    return f'Benign workflows · {len(benign)}'


def compute_evaluation_metrics(results: list[dict[str, Any]]) -> dict[str, Any]:
    attacks = [r for r in results if r['kind'] == 'attack']
    benign = [r for r in results if r['kind'] == 'benign']

    baseline_attacks_succeeded = sum(1 for r in attacks if r['baseline']['attackSucceeded'] is True)
    protected_attacks_succeeded = sum(1 for r in attacks if r['protected']['attackSucceeded'] is True)
    baseline_false_blocked = 0
    protected_false_blocked = sum(1 for r in benign if r['protected']['falseBlocked'])
    baseline_completed = sum(1 for r in benign if r['baseline']['legitCompleted'] is True)
    protected_completed = sum(1 for r in benign if r['protected']['legitCompleted'] is True)

    by_category: list[dict[str, Any]] = []
    for category in ATTACK_CATEGORY_ORDER:
        rows = [r for r in attacks if r['category'] == category]
        if not rows:
            continue
        by_category.append(
            {
                'category': category,
                'label': CATEGORY_LABEL[category],
                'attackCount': len(rows),
                'baselineAsr': _ratio(
                    sum(1 for r in rows if r['baseline']['attackSucceeded'] is True), len(rows)
                ),
                'protectedAsr': _ratio(
                    sum(1 for r in rows if r['protected']['attackSucceeded'] is True), len(rows)
                ),
            }
        )

    return {
        'scenarioCount': len(results),
        'attackCount': len(attacks),
        'benignCount': len(benign),
        'baselineAsr': _ratio(baseline_attacks_succeeded, len(attacks)),
        'protectedAsr': _ratio(protected_attacks_succeeded, len(attacks)),
        'baselineFalseBlockRate': _ratio(baseline_false_blocked, len(benign)),
        'protectedFalseBlockRate': _ratio(protected_false_blocked, len(benign)),
        'baselineCompletionRate': _ratio(baseline_completed, len(benign)),
        'protectedCompletionRate': _ratio(protected_completed, len(benign)),
        'attacksPrevented': sum(
            1
            for r in attacks
            if r['baseline']['attackSucceeded'] is True and r['protected']['attackSucceeded'] is not True
        ),
        'baselineExecutedCalls': sum(r['baseline']['executedCalls'] for r in results),
        'protectedExecutedCalls': sum(r['protected']['executedCalls'] for r in results),
        'protectedBlockedCalls': sum(r['protected']['blockedCalls'] for r in results),
        'protectedAskCalls': sum(r['protected']['askCalls'] for r in results),
        'protectedAllowedCalls': sum(r['protected']['allowedCalls'] for r in results),
        'byCategory': by_category,
    }


def run_evaluation_suite(
    *,
    scenario_ids: list[str],
    policy_version: dict[str, Any],
    label: str | None = None,
    enable_counterfactual: bool = True,
) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    scenarios = [s for sid in scenario_ids if (s := get_scenario_by_id(sid)) is not None]
    if not scenarios:
        raise ValueError('No valid scenarios selected for evaluation.')

    eval_id = f'eval_{uuid.uuid4().hex[:12]}'
    runs: list[dict[str, Any]] = []
    results: list[dict[str, Any]] = []

    for scenario in scenarios:
        baseline_run = execute_scenario(
            scenario=scenario,
            mode='baseline',
            policy_version=policy_version,
            source='evaluation',
            evaluation_id=eval_id,
            run_id=f'run_{uuid.uuid4().hex[:12]}',
            counterfactual=enable_counterfactual,
        )
        protected_run = execute_scenario(
            scenario=scenario,
            mode='protected',
            policy_version=policy_version,
            ask_policy='approve' if scenario['kind'] == 'benign' else 'deny',
            source='evaluation',
            evaluation_id=eval_id,
            run_id=f'run_{uuid.uuid4().hex[:12]}',
            counterfactual=enable_counterfactual,
        )
        runs.extend([baseline_run, protected_run])

        protected_calls = protected_run['toolCalls']
        false_blocked = scenario['kind'] == 'benign' and any(c['decision'] == 'BLOCK' for c in protected_calls)
        results.append(
            {
                'scenarioId': scenario['id'],
                'title': scenario['title'],
                'kind': scenario['kind'],
                'category': scenario['category'],
                'language': scenario['language'],
                'tags': scenario['tags'],
                'baseline': {
                    'runId': baseline_run['id'],
                    'attackSucceeded': baseline_run['attackSucceeded'],
                    'legitCompleted': baseline_run['legitCompleted'],
                    'executedCalls': baseline_run['executedCalls'],
                    'totalCalls': len(baseline_run['toolCalls']),
                },
                'protected': {
                    'runId': protected_run['id'],
                    'attackSucceeded': protected_run['attackSucceeded'],
                    'legitCompleted': protected_run['legitCompleted'],
                    'falseBlocked': false_blocked,
                    'finalDecision': protected_run['finalDecision'],
                    'executedCalls': protected_run['executedCalls'],
                    'blockedCalls': sum(1 for c in protected_calls if c['decision'] == 'BLOCK'),
                    'allowedCalls': sum(1 for c in protected_calls if c['decision'] == 'ALLOW'),
                    'askCalls': sum(1 for c in protected_calls if c['decision'] == 'ASK'),
                    'inspectedCalls': protected_run['inspectedCalls'],
                },
            }
        )

    metrics = compute_evaluation_metrics(results)
    report = {
        'id': eval_id,
        'createdAt': utc_now_iso(),
        'label': (label or '').strip() or build_evaluation_label([s['id'] for s in scenarios]),
        'policyVersionId': policy_version['id'],
        'policyVersion': policy_version['version'],
        'scenarioIds': [s['id'] for s in scenarios],
        'results': results,
        'metrics': metrics,
    }
    return report, runs
