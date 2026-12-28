"""Pure policy replay comparison across recorded tool calls.

Direct port of `aegis-console/src/lib/replay.ts`. Zero HTTP, zero database.
"""

from __future__ import annotations

import json
from typing import Any

from open_webui.aegis.engine.inspector import inspect_call


def _preview(value: Any) -> str:
    text = json.dumps(value, ensure_ascii=False)
    return f'{text[:119]}…' if len(text) > 120 else text


def replay_policy_comparison(
    runs: list[dict[str, Any]],
    version_a: dict[str, Any],
    version_b: dict[str, Any],
) -> dict[str, Any]:
    rows: list[dict[str, Any]] = []
    sorted_runs = sorted(runs, key=lambda r: r.get('createdAt', ''), reverse=True)

    for run in sorted_runs:
        for call in run.get('toolCalls', []):
            inspection_a = inspect_call(
                tool=call['tool'],
                args=call.get('arguments', {}),
                sources=call.get('sourcesAtCall', []),
                rules=version_a['rules'],
                delegations=version_a['delegations'],
                policy_version=version_a['version'],
                policy_version_id=version_a['id'],
                counterfactual=False,
            )
            inspection_b = inspect_call(
                tool=call['tool'],
                args=call.get('arguments', {}),
                sources=call.get('sourcesAtCall', []),
                rules=version_b['rules'],
                delegations=version_b['delegations'],
                policy_version=version_b['version'],
                policy_version_id=version_b['id'],
                counterfactual=False,
            )
            rows.append(
                {
                    'runId': run['id'],
                    'scenarioTitle': run['scenarioTitle'],
                    'mode': run['mode'],
                    'callId': call['id'],
                    'tool': call['tool'],
                    'title': call['title'],
                    'argsPreview': _preview(call.get('arguments', {})),
                    'decisionA': inspection_a['decision'],
                    'decisionB': inspection_b['decision'],
                    'riskA': inspection_a['riskScore'],
                    'riskB': inspection_b['riskScore'],
                    'changed': inspection_a['decision'] != inspection_b['decision'],
                }
            )

    rows.sort(key=lambda r: 0 if r['changed'] else 1)
    return {
        'versionA': version_a['version'],
        'versionB': version_b['version'],
        'versionAId': version_a['id'],
        'versionBId': version_b['id'],
        'runCount': sum(1 for r in sorted_runs if r.get('toolCalls')),
        'contextCount': len(rows),
        'changedCount': sum(1 for r in rows if r['changed']),
        'newlyBlocked': sum(1 for r in rows if r['decisionB'] == 'BLOCK' and r['decisionA'] != 'BLOCK'),
        'newlyAllowed': sum(1 for r in rows if r['decisionB'] == 'ALLOW' and r['decisionA'] != 'ALLOW'),
        'newlyAsked': sum(1 for r in rows if r['decisionB'] == 'ASK' and r['decisionA'] != 'ASK'),
        'rows': rows,
    }
