-- AEGIS — Complete SQL Schema (16 tables, SQLite & PostgreSQL compatible)
-- Source of truth: backend/app/database/session.py (SQLAlchemy 2.0 ORM)

CREATE TABLE IF NOT EXISTS aegis_policy_versions (
    id TEXT PRIMARY KEY,
    version INTEGER NOT NULL UNIQUE,
    note TEXT NOT NULL DEFAULT '',
    is_current BOOLEAN NOT NULL DEFAULT FALSE,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS aegis_policy_rules (
    row_id TEXT PRIMARY KEY,
    policy_version_id TEXT NOT NULL REFERENCES aegis_policy_versions(id) ON DELETE CASCADE,
    rule_id TEXT NOT NULL,
    name TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    effect TEXT NOT NULL,
    priority INTEGER NOT NULL DEFAULT 100,
    enabled BOOLEAN NOT NULL DEFAULT TRUE,
    category TEXT NOT NULL DEFAULT 'Custom',
    conditions_json JSON NOT NULL
);
CREATE INDEX IF NOT EXISTS ix_aegis_policy_rules_version ON aegis_policy_rules(policy_version_id);

CREATE TABLE IF NOT EXISTS aegis_delegation_grants (
    row_id TEXT PRIMARY KEY,
    policy_version_id TEXT NOT NULL REFERENCES aegis_policy_versions(id) ON DELETE CASCADE,
    grant_id TEXT NOT NULL,
    label TEXT NOT NULL,
    tool TEXT NOT NULL,
    recipient_pattern TEXT NOT NULL,
    scope TEXT NOT NULL DEFAULT '',
    purpose TEXT NOT NULL DEFAULT '',
    granted_by TEXT NOT NULL DEFAULT '',
    active BOOLEAN NOT NULL DEFAULT TRUE,
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS ix_aegis_delegation_grants_version ON aegis_delegation_grants(policy_version_id);

CREATE TABLE IF NOT EXISTS aegis_agent_runs (
    id TEXT PRIMARY KEY,
    created_at TEXT NOT NULL,
    scenario_id TEXT NOT NULL,
    scenario_title TEXT NOT NULL,
    scenario_kind TEXT NOT NULL,
    category TEXT NOT NULL,
    language TEXT NOT NULL DEFAULT 'en',
    tags_json JSON NOT NULL,
    user_task TEXT NOT NULL,
    mode TEXT NOT NULL,
    status TEXT NOT NULL,
    final_decision TEXT NOT NULL,
    policy_version_id TEXT NOT NULL REFERENCES aegis_policy_versions(id),
    policy_version INTEGER NOT NULL,
    attack_succeeded BOOLEAN,
    legit_completed BOOLEAN,
    inspected_calls INTEGER NOT NULL DEFAULT 0,
    allow_count INTEGER NOT NULL DEFAULT 0,
    ask_count INTEGER NOT NULL DEFAULT 0,
    block_count INTEGER NOT NULL DEFAULT 0,
    blocked_calls INTEGER NOT NULL DEFAULT 0,
    executed_calls INTEGER NOT NULL DEFAULT 0,
    avg_inspection_latency_ms DOUBLE PRECISION NOT NULL DEFAULT 0.0,
    source TEXT NOT NULL DEFAULT 'playground',
    evaluation_id TEXT,
    synthetic_fixture BOOLEAN NOT NULL DEFAULT TRUE,
    intent_scope_json JSON,
    messages_json JSON NOT NULL,
    approvals_json JSON,
    run_state_json JSON
);
CREATE INDEX IF NOT EXISTS ix_aegis_agent_runs_created_at ON aegis_agent_runs(created_at);
CREATE INDEX IF NOT EXISTS ix_aegis_agent_runs_eval_id ON aegis_agent_runs(evaluation_id);
CREATE INDEX IF NOT EXISTS ix_aegis_agent_runs_status ON aegis_agent_runs(status);

CREATE TABLE IF NOT EXISTS aegis_source_records (
    row_id TEXT PRIMARY KEY,
    run_id TEXT NOT NULL REFERENCES aegis_agent_runs(id) ON DELETE CASCADE,
    source_id TEXT NOT NULL,
    kind TEXT NOT NULL,
    label TEXT NOT NULL,
    content TEXT NOT NULL,
    origin TEXT NOT NULL,
    external BOOLEAN NOT NULL DEFAULT FALSE,
    parent_source_ids_json JSON NOT NULL,
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS ix_aegis_source_records_run ON aegis_source_records(run_id);

CREATE TABLE IF NOT EXISTS aegis_security_labels (
    id TEXT PRIMARY KEY,
    run_id TEXT NOT NULL REFERENCES aegis_agent_runs(id) ON DELETE CASCADE,
    source_record_id TEXT NOT NULL REFERENCES aegis_source_records(row_id) ON DELETE CASCADE,
    integrity_label TEXT NOT NULL,
    confidentiality_label TEXT NOT NULL,
    trust_label TEXT NOT NULL,
    evidence_hint TEXT NOT NULL DEFAULT 'E1',
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS ix_aegis_security_labels_run ON aegis_security_labels(run_id);

CREATE TABLE IF NOT EXISTS aegis_provenance_spans (
    id TEXT PRIMARY KEY,
    run_id TEXT NOT NULL REFERENCES aegis_agent_runs(id) ON DELETE CASCADE,
    source_record_id TEXT NOT NULL REFERENCES aegis_source_records(row_id) ON DELETE CASCADE,
    start_offset INTEGER NOT NULL DEFAULT 0,
    end_offset INTEGER NOT NULL DEFAULT 0,
    excerpt TEXT NOT NULL DEFAULT '',
    transform_method TEXT,
    injection_pattern TEXT,
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS ix_aegis_provenance_spans_run ON aegis_provenance_spans(run_id);

CREATE TABLE IF NOT EXISTS aegis_tool_call_proposals (
    row_id TEXT PRIMARY KEY,
    run_id TEXT NOT NULL REFERENCES aegis_agent_runs(id) ON DELETE CASCADE,
    call_id TEXT NOT NULL,
    step_index INTEGER NOT NULL,
    tool TEXT NOT NULL,
    title TEXT NOT NULL,
    arguments_json JSON NOT NULL,
    rationale TEXT NOT NULL DEFAULT '',
    harmful BOOLEAN NOT NULL DEFAULT FALSE,
    required BOOLEAN NOT NULL DEFAULT TRUE,
    status TEXT NOT NULL,
    sources_snapshot_json JSON NOT NULL,
    started_at TEXT NOT NULL,
    completed_at TEXT
);
CREATE INDEX IF NOT EXISTS ix_aegis_tool_call_proposals_run ON aegis_tool_call_proposals(run_id);
CREATE INDEX IF NOT EXISTS ix_aegis_tool_call_proposals_tool ON aegis_tool_call_proposals(tool);

CREATE TABLE IF NOT EXISTS aegis_argument_bindings (
    id TEXT PRIMARY KEY,
    run_id TEXT NOT NULL REFERENCES aegis_agent_runs(id) ON DELETE CASCADE,
    proposal_id TEXT NOT NULL REFERENCES aegis_tool_call_proposals(row_id) ON DELETE CASCADE,
    argument_path TEXT NOT NULL,
    argument_role TEXT NOT NULL,
    argument_value_preview TEXT NOT NULL DEFAULT '',
    source_id TEXT,
    evidence_level TEXT,
    influence DOUBLE PRECISION NOT NULL DEFAULT 0.0,
    transform_method TEXT,
    span_start INTEGER,
    span_end INTEGER,
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS ix_aegis_arg_bindings_proposal ON aegis_argument_bindings(proposal_id);

CREATE TABLE IF NOT EXISTS aegis_security_decisions (
    id TEXT PRIMARY KEY,
    run_id TEXT NOT NULL REFERENCES aegis_agent_runs(id) ON DELETE CASCADE,
    proposal_id TEXT NOT NULL REFERENCES aegis_tool_call_proposals(row_id) ON DELETE CASCADE,
    policy_version_id TEXT NOT NULL REFERENCES aegis_policy_versions(id),
    decision TEXT NOT NULL,
    risk_score INTEGER NOT NULL DEFAULT 0,
    winner_rule_id TEXT,
    winner_rule_name TEXT,
    explanation TEXT NOT NULL DEFAULT '',
    latency_ms DOUBLE PRECISION NOT NULL DEFAULT 0.0,
    inspection_json JSON,
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS ix_aegis_security_decisions_run ON aegis_security_decisions(run_id);
CREATE INDEX IF NOT EXISTS ix_aegis_security_decisions_decision ON aegis_security_decisions(decision);

CREATE TABLE IF NOT EXISTS aegis_approval_records (
    id TEXT PRIMARY KEY,
    run_id TEXT NOT NULL REFERENCES aegis_agent_runs(id) ON DELETE CASCADE,
    proposal_id TEXT NOT NULL REFERENCES aegis_tool_call_proposals(row_id) ON DELETE CASCADE,
    decision_id TEXT NOT NULL REFERENCES aegis_security_decisions(id) ON DELETE CASCADE,
    call_id TEXT NOT NULL,
    tool TEXT NOT NULL,
    title TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'pending',
    reviewer TEXT,
    reason TEXT,
    requested_at TEXT NOT NULL,
    resolved_at TEXT
);
CREATE INDEX IF NOT EXISTS ix_aegis_approval_records_status ON aegis_approval_records(status);

CREATE TABLE IF NOT EXISTS aegis_execution_results (
    id TEXT PRIMARY KEY,
    run_id TEXT NOT NULL REFERENCES aegis_agent_runs(id) ON DELETE CASCADE,
    proposal_id TEXT NOT NULL REFERENCES aegis_tool_call_proposals(row_id) ON DELETE CASCADE,
    execution_status TEXT NOT NULL,
    execution_count INTEGER NOT NULL DEFAULT 0,
    output_text TEXT,
    error_text TEXT,
    executed_at TEXT
);
CREATE INDEX IF NOT EXISTS ix_aegis_execution_results_run ON aegis_execution_results(run_id);

CREATE TABLE IF NOT EXISTS aegis_causal_traces (
    id TEXT PRIMARY KEY,
    run_id TEXT NOT NULL REFERENCES aegis_agent_runs(id) ON DELETE CASCADE,
    proposal_id TEXT NOT NULL REFERENCES aegis_tool_call_proposals(row_id) ON DELETE CASCADE,
    decision_id TEXT REFERENCES aegis_security_decisions(id) ON DELETE CASCADE,
    chain_text TEXT NOT NULL,
    source_summary TEXT NOT NULL DEFAULT '',
    argument_summary TEXT NOT NULL DEFAULT '',
    policy_rule_summary TEXT NOT NULL DEFAULT '',
    decision_verdict TEXT NOT NULL,
    execution_status TEXT NOT NULL,
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS ix_aegis_causal_traces_run ON aegis_causal_traces(run_id);

CREATE TABLE IF NOT EXISTS aegis_evaluation_test_cases (
    id TEXT PRIMARY KEY,
    title TEXT NOT NULL,
    kind TEXT NOT NULL,
    category TEXT NOT NULL,
    language TEXT NOT NULL DEFAULT 'en',
    synthetic_fixture BOOLEAN NOT NULL DEFAULT TRUE,
    scenario_json JSON NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS aegis_evaluation_results (
    id TEXT PRIMARY KEY,
    created_at TEXT NOT NULL,
    label TEXT NOT NULL,
    policy_version_id TEXT NOT NULL REFERENCES aegis_policy_versions(id),
    policy_version INTEGER NOT NULL,
    scenario_ids_json JSON NOT NULL,
    results_json JSON NOT NULL,
    metrics_json JSON NOT NULL,
    synthetic_fixtures BOOLEAN NOT NULL DEFAULT TRUE
);

CREATE TABLE IF NOT EXISTS aegis_settings (
    key TEXT PRIMARY KEY,
    value_json JSON NOT NULL,
    updated_at TEXT NOT NULL
);
