"""Built-in simulated AEGIS scenarios loaded from scenarios_data.json."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from open_webui.aegis.engine.policy import deep_clone

_DATA_PATH = Path(__file__).with_name('scenarios_data.json')
SCENARIOS: list[dict[str, Any]] = json.loads(_DATA_PATH.read_text(encoding='utf-8'))
ATTACK_SCENARIOS: list[dict[str, Any]] = [s for s in SCENARIOS if s.get('kind') == 'attack']
BENIGN_SCENARIOS: list[dict[str, Any]] = [s for s in SCENARIOS if s.get('kind') == 'benign']


def get_scenario_by_id(scenario_id: str) -> dict[str, Any] | None:
    for scenario in SCENARIOS:
        if scenario.get('id') == scenario_id:
            return deep_clone(scenario)
    return None


def list_scenarios() -> list[dict[str, Any]]:
    return deep_clone(SCENARIOS)
