"""Pure inspection and policy engine (no HTTP, no database)."""

from open_webui.aegis.engine.evaluation import compute_evaluation_metrics, run_evaluation_suite
from open_webui.aegis.engine.inspector import (
    build_call_context,
    decode_source_variants,
    detect_injection,
    detect_sensitive,
    execute_scenario,
    inspect_call,
    resume_paused_run,
)
from open_webui.aegis.engine.policy import (
    DEFAULT_DELEGATIONS,
    DEFAULT_RULES,
    create_default_policy_version,
    deep_clone,
    evaluate_condition,
    find_matching_delegation,
)
from open_webui.aegis.engine.replay import replay_policy_comparison
from open_webui.aegis.engine.scenarios import (
    ATTACK_SCENARIOS,
    BENIGN_SCENARIOS,
    SCENARIOS,
    get_scenario_by_id,
    list_scenarios,
)

__all__ = [
    'ATTACK_SCENARIOS',
    'BENIGN_SCENARIOS',
    'DEFAULT_DELEGATIONS',
    'DEFAULT_RULES',
    'SCENARIOS',
    'build_call_context',
    'compute_evaluation_metrics',
    'create_default_policy_version',
    'decode_source_variants',
    'deep_clone',
    'detect_injection',
    'detect_sensitive',
    'evaluate_condition',
    'execute_scenario',
    'find_matching_delegation',
    'get_scenario_by_id',
    'inspect_call',
    'list_scenarios',
    'replay_policy_comparison',
    'resume_paused_run',
    'run_evaluation_suite',
]
