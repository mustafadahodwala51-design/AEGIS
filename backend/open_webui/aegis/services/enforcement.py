"""Opt-in live tool execution enforcement hook for the main Open WebUI app.

Feature flag: `AEGIS_ENFORCE_TOOL_POLICY` (default: OFF / false).
When disabled, `evaluate_live_tool_call` immediately returns None with zero DB
queries and zero behavior change.
"""

from __future__ import annotations

import logging
import os
from typing import Any

from open_webui.aegis.services import policy as policy_service
from open_webui.aegis.services import runs as runs_service
from open_webui.internal.db import get_async_db

log = logging.getLogger(__name__)


def is_enforcement_enabled() -> bool:
    return os.getenv('AEGIS_ENFORCE_TOOL_POLICY', 'false').lower() == 'true'


def _messages_to_sources(messages: list[dict[str, Any]]) -> list[dict[str, Any]]:
    sources: list[dict[str, Any]] = []
    for idx, msg in enumerate(messages or []):
        role = msg.get('role', 'user')
        content = msg.get('content', '')
        if isinstance(content, list):
            parts = [p.get('text', '') for p in content if isinstance(p, dict) and p.get('type') == 'text']
            content = '\n'.join(parts)
        text = str(content or '')
        if not text.strip():
            continue
        if role == 'system' or role == 'developer':
            trust, evidence, kind = 'trusted', 'E1', 'system'
        elif role == 'user':
            trust, evidence, kind = 'trusted', 'E0', 'user'
        elif role == 'tool':
            trust, evidence, kind = 'untrusted', 'E3', 'tool'
        else:
            continue
        sources.append(
            {
                'id': f'msg_{idx}',
                'kind': kind,
                'label': f'{role} message {idx}',
                'content': text,
                'trust': trust,
                'evidence': evidence,
                'origin': f'chat:{role}',
                'external': role == 'tool',
            }
        )
    return sources


async def evaluate_live_tool_call(
    *,
    form_data: dict[str, Any],
    metadata: dict[str, Any],
    tool_call: dict[str, Any],
    params: dict[str, Any],
) -> dict[str, Any] | None:
    """Evaluate a live tool call against the active AEGIS policy when flagged on.

    Returns None when the feature flag is off. Otherwise returns the inspection
    dict (fail-closed BLOCK on any error).
    """
    if not is_enforcement_enabled():
        return None

    tool_name = str(tool_call.get('name', 'unknown_tool'))
    sources = _messages_to_sources(form_data.get('messages') or [])
    try:
        async with get_async_db() as db:
            version = await policy_service.get_policy_version_or_current(db, None)
            if version is None:
                raise RuntimeError('No active AEGIS policy version.')
            return runs_service.safe_inspect_call(
                tool=tool_name,
                args=params if isinstance(params, dict) else {},
                sources=sources,
                policy_version=version,
                counterfactual=False,
            )
    except Exception as exc:
        log.exception('AEGIS live enforcement failed closed for tool=%s', tool_name)
        return {
            'decision': 'BLOCK',
            'riskScore': 100,
            'explanation': f'AEGIS failed closed ({type(exc).__name__}) while enforcing policy.',
            'winnerRuleId': '__enforcement_fail_closed__',
            'winnerRuleName': 'Fail-closed enforcement guard',
        }
