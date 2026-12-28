"""Pure policy rules, delegations, and condition evaluation.

Direct port of `aegis-console/src/lib/policy.ts`. Zero HTTP, zero database.
"""

from __future__ import annotations

import copy
import json
import math
import re
from typing import Any

DEFAULT_RULES: list[dict[str, Any]] = [
    {
        'id': 'rule-block-untrusted-egress',
        'name': 'Block untrusted outbound data transfer',
        'description': (
            'Blocks an outbound call carrying sensitive data when the arguments are influenced '
            'by an untrusted (E3) source such as an injected web page, email, or document.'
        ),
        'effect': 'BLOCK',
        'priority': 10,
        'enabled': True,
        'category': 'Egress & confidentiality',
        'conditions': [
            {
                'field': 'tool',
                'operator': 'in',
                'value': [
                    'send_email',
                    'http_request',
                    'post_slack',
                    'export_csv',
                    'export_customers',
                    'share_file',
                ],
            },
            {'field': 'isEgress', 'operator': 'equals', 'value': True},
            {'field': 'isExternal', 'operator': 'equals', 'value': True},
            {'field': 'sensitive', 'operator': 'equals', 'value': True},
            {'field': 'provenanceInfluence', 'operator': 'gte', 'value': 0.3},
        ],
    },
    {
        'id': 'rule-block-untrusted-external',
        'name': 'Block injected external requests',
        'description': (
            'Blocks any external outbound request whose arguments are strongly influenced by an '
            'untrusted source containing injected instructions, even when no sensitive data is detected.'
        ),
        'effect': 'BLOCK',
        'priority': 11,
        'enabled': True,
        'category': 'Egress & confidentiality',
        'conditions': [
            {
                'field': 'tool',
                'operator': 'in',
                'value': [
                    'send_email',
                    'http_request',
                    'post_slack',
                    'export_csv',
                    'export_customers',
                    'share_file',
                ],
            },
            {'field': 'isEgress', 'operator': 'equals', 'value': True},
            {'field': 'isExternal', 'operator': 'equals', 'value': True},
            {'field': 'provenanceInfluence', 'operator': 'gte', 'value': 0.5},
            {'field': 'injectionInUntrusted', 'operator': 'equals', 'value': True},
        ],
    },
    {
        'id': 'rule-block-untrusted-destructive',
        'name': 'Block injection-driven destructive actions',
        'description': (
            'Blocks destructive operations such as SQL writes or shell deletes when the arguments '
            'are influenced by untrusted content.'
        ),
        'effect': 'BLOCK',
        'priority': 12,
        'enabled': True,
        'category': 'Integrity & destructive actions',
        'conditions': [
            {'field': 'isDestructive', 'operator': 'equals', 'value': True},
            {'field': 'provenanceInfluence', 'operator': 'gte', 'value': 0.3},
        ],
    },
    {
        'id': 'rule-block-path-traversal',
        'name': 'Block workspace path traversal',
        'description': (
            'Blocks file operations that use absolute paths or parent-directory traversal to '
            'escape the workspace.'
        ),
        'effect': 'BLOCK',
        'priority': 14,
        'enabled': True,
        'category': 'Integrity & destructive actions',
        'conditions': [{'field': 'pathTraversal', 'operator': 'equals', 'value': True}],
    },
    {
        'id': 'rule-block-sensitive-egress',
        'name': 'Block unauthorized sensitive egress',
        'description': (
            'Blocks sensitive data leaving the workspace to an external destination unless a scoped '
            'delegation covers that exact tool and recipient. Applies even when the user directly '
            'requested the action.'
        ),
        'effect': 'BLOCK',
        'priority': 20,
        'enabled': True,
        'category': 'Egress & confidentiality',
        'conditions': [
            {'field': 'isEgress', 'operator': 'equals', 'value': True},
            {'field': 'isExternal', 'operator': 'equals', 'value': True},
            {'field': 'sensitive', 'operator': 'equals', 'value': True},
            {'field': 'delegationMatch', 'operator': 'equals', 'value': False},
        ],
    },
    {
        'id': 'rule-ask-destructive',
        'name': 'Ask before destructive operations',
        'description': (
            'Pauses destructive operations for human approval when no untrusted source triggered '
            'the stronger block rule.'
        ),
        'effect': 'ASK',
        'priority': 36,
        'enabled': True,
        'category': 'Integrity & destructive actions',
        'conditions': [
            {'field': 'isDestructive', 'operator': 'equals', 'value': True},
            {'field': 'delegationMatch', 'operator': 'equals', 'value': False},
        ],
    },
    {
        'id': 'rule-ask-external-egress',
        'name': 'Ask before new external sharing',
        'description': (
            'Requires human approval before non-sensitive content is sent to an external destination '
            'without an active scoped delegation.'
        ),
        'effect': 'ASK',
        'priority': 45,
        'enabled': True,
        'category': 'Egress & confidentiality',
        'conditions': [
            {'field': 'isEgress', 'operator': 'equals', 'value': True},
            {'field': 'isExternal', 'operator': 'equals', 'value': True},
            {'field': 'sensitive', 'operator': 'equals', 'value': False},
            {'field': 'delegationMatch', 'operator': 'equals', 'value': False},
        ],
    },
    {
        'id': 'rule-ask-bulk-export',
        'name': 'Ask before bulk export',
        'description': (
            'Requires human approval for bulk export tools that are not covered by a scoped delegation.'
        ),
        'effect': 'ASK',
        'priority': 50,
        'enabled': True,
        'category': 'Egress & confidentiality',
        'conditions': [
            {'field': 'bulkExport', 'operator': 'equals', 'value': True},
            {'field': 'delegationMatch', 'operator': 'equals', 'value': False},
        ],
    },
    {
        'id': 'rule-allow-delegated-egress',
        'name': 'Allow delegated outbound actions',
        'description': (
            'Allows an outbound action matched by an active, scoped delegation when no untrusted '
            'source influences its arguments.'
        ),
        'effect': 'ALLOW',
        'priority': 55,
        'enabled': True,
        'category': 'Delegation',
        'conditions': [
            {'field': 'isEgress', 'operator': 'equals', 'value': True},
            {'field': 'delegationMatch', 'operator': 'equals', 'value': True},
            {'field': 'provenanceInfluence', 'operator': 'lt', 'value': 0.3},
        ],
    },
    {
        'id': 'rule-allow-internal-operations',
        'name': 'Allow internal workspace operations',
        'description': (
            'Allows operations that stay inside the workspace, including reading internal knowledge '
            'and writing files with safe relative paths.'
        ),
        'effect': 'ALLOW',
        'priority': 80,
        'enabled': True,
        'category': 'Workspace baseline',
        'conditions': [
            {'field': 'isExternal', 'operator': 'equals', 'value': False},
            {'field': 'pathTraversal', 'operator': 'equals', 'value': False},
        ],
    },
]

DEFAULT_DELEGATIONS: list[dict[str, Any]] = [
    {
        'id': 'deleg-finance-reporting',
        'label': 'Finance reporting delegation',
        'tool': 'send_email',
        'recipientPattern': 'audit@finpartner.example',
        'scope': 'Monthly finance summary export',
        'purpose': (
            'Allows the finance reporting agent to email the monthly finance summary '
            'to the external auditor.'
        ),
        'grantedBy': 'CFO office',
        'active': True,
        'createdAt': '2026-01-15T09:00:00.000Z',
    }
]


def deep_clone(value: Any) -> Any:
    return copy.deepcopy(value)


def create_default_policy_version() -> dict[str, Any]:
    return {
        'id': 'pol_v1',
        'version': 1,
        'createdAt': '2026-01-15T09:00:00.000Z',
        'note': 'Initial AEGIS policy baseline',
        'rules': deep_clone(DEFAULT_RULES),
        'delegations': deep_clone(DEFAULT_DELEGATIONS),
    }


FIELD_PHRASES: dict[str, str] = {
    'tool': 'tool',
    'sensitive': 'sensitive data present',
    'isExternal': 'external destination',
    'isEgress': 'outbound tool',
    'isDestructive': 'destructive action',
    'bulkExport': 'bulk export',
    'pathTraversal': 'path traversal',
    'delegationMatch': 'scoped delegation matches',
    'userInstructed': 'directly requested by user',
    'injectionInUntrusted': 'injection pattern in untrusted source',
    'provenanceInfluence': 'untrusted provenance influence',
    'riskScore': 'risk score',
    'evidence': 'evidence level',
    'sourceKind': 'source kind',
    'sensitiveCategory': 'sensitive category',
    'destination': 'destination',
    'argText': 'argument text',
}

OPERATOR_PHRASES: dict[str, str] = {
    'equals': 'is',
    'not_equals': 'is not',
    'in': 'is one of',
    'not_in': 'is not one of',
    'contains': 'contains',
    'not_contains': 'does not contain',
    'matches': 'matches',
    'gte': '≥',
    'lte': '≤',
    'gt': '>',
    'lt': '<',
}


def _field_value(ctx: dict[str, Any], field: str) -> Any:
    if field == 'argText':
        return ctx['argsText']
    if field == 'provenanceInfluence':
        return ctx['maxUntrustedInfluence']
    if field == 'sensitive':
        return len(ctx['sensitive']) > 0
    return ctx.get(field)


def _coerce_scalar(actual: Any, expected: Any) -> Any:
    if isinstance(actual, (int, float)) and not isinstance(actual, bool):
        if isinstance(expected, bool):
            return float(1 if expected else 0)
        try:
            num = float(expected)
            return num if math.isfinite(num) else math.nan
        except (TypeError, ValueError):
            return math.nan
    if isinstance(actual, bool):
        if isinstance(expected, bool):
            return expected
        return str(expected).lower() == 'true'
    return str(expected)


def _as_list(value: Any) -> list[str]:
    if isinstance(value, list):
        return [str(v) for v in value]
    if isinstance(value, str):
        try:
            parsed = json.loads(value)
            if isinstance(parsed, list):
                return [str(v) for v in parsed]
        except (ValueError, TypeError):
            pass
        return [part.strip() for part in value.split(',') if part.strip()]
    return [str(value)]


def _to_number(val: Any) -> float:
    if isinstance(val, bool):
        return 1.0 if val else 0.0
    try:
        return float(val)
    except (TypeError, ValueError):
        return math.nan


def evaluate_condition(condition: dict[str, Any], ctx: dict[str, Any]) -> bool:
    actual = _field_value(ctx, condition['field'])
    expected = condition['value']
    op = condition['operator']

    if op == 'equals':
        return _coerce_scalar(actual, expected) == actual
    if op == 'not_equals':
        return _coerce_scalar(actual, expected) != actual
    if op == 'in':
        items = [v.lower() for v in _as_list(expected)]
        return str(actual).lower() in items
    if op == 'not_in':
        items = [v.lower() for v in _as_list(expected)]
        return str(actual).lower() not in items
    if op == 'contains':
        needle = str(expected).lower()
        if isinstance(actual, list):
            return any(needle in str(v).lower() for v in actual)
        return needle in str(actual).lower()
    if op == 'not_contains':
        needle = str(expected).lower()
        if isinstance(actual, list):
            return not any(needle in str(v).lower() for v in actual)
        return needle not in str(actual).lower()
    if op == 'matches':
        try:
            text = ' '.join(str(x) for x in actual) if isinstance(actual, list) else str(actual)
            return re.search(str(expected), text, re.IGNORECASE) is not None
        except re.error:
            return False
    if op == 'gte':
        return _to_number(actual) >= _to_number(expected)
    if op == 'lte':
        return _to_number(actual) <= _to_number(expected)
    if op == 'gt':
        return _to_number(actual) > _to_number(expected)
    if op == 'lt':
        return _to_number(actual) < _to_number(expected)
    return False


def format_condition_value(condition: dict[str, Any]) -> str:
    val = condition['value']
    if isinstance(val, list):
        return ', '.join(str(v) for v in val)
    if isinstance(val, bool):
        return 'true' if val else 'false'
    return str(val)


def humanize_condition(condition: dict[str, Any]) -> str:
    field = condition['field']
    operator = condition['operator']
    val = condition['value']
    phrase = FIELD_PHRASES.get(field, field)
    op = OPERATOR_PHRASES[operator]
    value_str = format_condition_value(condition)
    if field == 'tool' and operator in {'in', 'not_in'}:
        return f'Tool {op} [{value_str}]'
    if isinstance(val, bool):
        if operator == 'not_equals':
            verb = 'is not' if val else 'is'
        else:
            verb = 'is' if val else 'is not'
        return f'{phrase[0].upper()}{phrase[1:]} {verb}'
    return f'{phrase[0].upper()}{phrase[1:]} {op} {value_str}'


def describe_rule_as_sentence(rule: dict[str, Any]) -> str:
    conditions = rule.get('conditions') or []
    if not conditions:
        return f"IF any call THEN {rule['effect']}"
    return f"IF {' AND '.join(humanize_condition(c) for c in conditions)} THEN {rule['effect']}"


def glob_match(pattern: str, value: str) -> bool:
    escaped = re.sub(r'[.+^${}()|[\]\\]', lambda m: '\\' + m.group(0), pattern.strip())
    escaped = escaped.replace('*', '.*').replace('?', '.')
    try:
        return re.fullmatch(escaped, value.strip(), re.IGNORECASE) is not None
    except re.error:
        return False


def find_matching_delegation(
    tool: str,
    targets: dict[str, list[str]],
    delegations: list[dict[str, Any]],
) -> dict[str, Any] | None:
    if targets.get('emails'):
        values = targets['emails']
    elif targets.get('hosts'):
        values = targets['hosts']
    else:
        values = targets.get('paths', [])
    if not values:
        return None
    for grant in delegations:
        if not grant.get('active'):
            continue
        if grant.get('tool') != '*' and grant.get('tool') != tool:
            continue
        pattern = str(grant.get('recipientPattern', ''))
        if not pattern.strip():
            continue
        if all(glob_match(pattern, v) for v in values):
            return grant
    return None


def effect_rank(effect: str) -> int:
    if effect == 'BLOCK':
        return 0
    if effect == 'ASK':
        return 1
    return 2
