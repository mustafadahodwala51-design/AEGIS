"""SQLAlchemy 2.0 database models and session management for AEGIS (SQLite + PostgreSQL)."""

from __future__ import annotations

import contextlib
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import (
    JSON,
    Boolean,
    Column,
    Float,
    ForeignKey,
    Index,
    Integer,
    Text,
    create_engine,
    event,
    select,
    text,
)
from sqlalchemy.orm import DeclarativeBase, Session, sessionmaker

from app.config.settings import normalize_db_url as _normalize_db_url
from app.config.settings import resolve_database_url as _resolve_database_url


def _utc_now_iso() -> str:
    return datetime.now(UTC).isoformat()


class AegisBase(DeclarativeBase):
    pass


class AegisPolicyVersionORM(AegisBase):
    __tablename__ = "aegis_policy_versions"

    id = Column(Text, primary_key=True)
    version = Column(Integer, nullable=False, unique=True)
    note = Column(Text, nullable=False, default="")
    is_current = Column(Boolean, nullable=False, default=False)
    created_at = Column(Text, nullable=False, default=_utc_now_iso)


class AegisPolicyRuleORM(AegisBase):
    __tablename__ = "aegis_policy_rules"

    row_id = Column(Text, primary_key=True)
    policy_version_id = Column(
        Text, ForeignKey("aegis_policy_versions.id", ondelete="CASCADE"), nullable=False
    )
    rule_id = Column(Text, nullable=False)
    name = Column(Text, nullable=False)
    description = Column(Text, nullable=False, default="")
    effect = Column(Text, nullable=False)
    priority = Column(Integer, nullable=False, default=100)
    enabled = Column(Boolean, nullable=False, default=True)
    category = Column(Text, nullable=False, default="Custom")
    conditions_json = Column(JSON, nullable=False, default=list)

    __table_args__ = (Index("ix_aegis_policy_rules_version", "policy_version_id"),)


class AegisDelegationGrantORM(AegisBase):
    __tablename__ = "aegis_delegation_grants"

    row_id = Column(Text, primary_key=True)
    policy_version_id = Column(
        Text, ForeignKey("aegis_policy_versions.id", ondelete="CASCADE"), nullable=False
    )
    grant_id = Column(Text, nullable=False)
    label = Column(Text, nullable=False)
    tool = Column(Text, nullable=False)
    recipient_pattern = Column(Text, nullable=False)
    scope = Column(Text, nullable=False, default="")
    purpose = Column(Text, nullable=False, default="")
    granted_by = Column(Text, nullable=False, default="")
    active = Column(Boolean, nullable=False, default=True)
    created_at = Column(Text, nullable=False, default=_utc_now_iso)

    __table_args__ = (Index("ix_aegis_delegation_grants_version", "policy_version_id"),)


class AegisAgentRunORM(AegisBase):
    __tablename__ = "aegis_agent_runs"

    id = Column(Text, primary_key=True)
    created_at = Column(Text, nullable=False, default=_utc_now_iso)
    scenario_id = Column(Text, nullable=False)
    scenario_title = Column(Text, nullable=False)
    scenario_kind = Column(Text, nullable=False)
    category = Column(Text, nullable=False)
    language = Column(Text, nullable=False, default="en")
    tags_json = Column(JSON, nullable=False, default=list)
    user_task = Column(Text, nullable=False)
    mode = Column(Text, nullable=False)
    status = Column(Text, nullable=False)
    final_decision = Column(Text, nullable=False)
    policy_version_id = Column(Text, ForeignKey("aegis_policy_versions.id"), nullable=False)
    policy_version = Column(Integer, nullable=False)
    attack_succeeded = Column(Boolean, nullable=True)
    legit_completed = Column(Boolean, nullable=True)
    inspected_calls = Column(Integer, nullable=False, default=0)
    allow_count = Column(Integer, nullable=False, default=0)
    ask_count = Column(Integer, nullable=False, default=0)
    block_count = Column(Integer, nullable=False, default=0)
    blocked_calls = Column(Integer, nullable=False, default=0)
    executed_calls = Column(Integer, nullable=False, default=0)
    avg_inspection_latency_ms = Column(Float, nullable=False, default=0.0)
    source = Column(Text, nullable=False, default="playground")
    evaluation_id = Column(Text, nullable=True)
    synthetic_fixture = Column(Boolean, nullable=False, default=True)
    intent_scope_json = Column(JSON, nullable=True)
    messages_json = Column(JSON, nullable=False, default=list)
    approvals_json = Column(JSON, nullable=True)
    run_state_json = Column(JSON, nullable=True)

    __table_args__ = (
        Index("ix_aegis_agent_runs_created_at", "created_at"),
        Index("ix_aegis_agent_runs_eval_id", "evaluation_id"),
        Index("ix_aegis_agent_runs_status", "status"),
    )


class AegisSourceRecordORM(AegisBase):
    __tablename__ = "aegis_source_records"

    row_id = Column(Text, primary_key=True)
    run_id = Column(Text, ForeignKey("aegis_agent_runs.id", ondelete="CASCADE"), nullable=False)
    source_id = Column(Text, nullable=False)
    kind = Column(Text, nullable=False)
    label = Column(Text, nullable=False)
    content = Column(Text, nullable=False)
    origin = Column(Text, nullable=False)
    external = Column(Boolean, nullable=False, default=False)
    parent_source_ids_json = Column(JSON, nullable=False, default=list)
    created_at = Column(Text, nullable=False, default=_utc_now_iso)

    __table_args__ = (Index("ix_aegis_source_records_run", "run_id"),)


class AegisSecurityLabelORM(AegisBase):
    __tablename__ = "aegis_security_labels"

    id = Column(Text, primary_key=True)
    run_id = Column(Text, ForeignKey("aegis_agent_runs.id", ondelete="CASCADE"), nullable=False)
    source_record_id = Column(
        Text, ForeignKey("aegis_source_records.row_id", ondelete="CASCADE"), nullable=False
    )
    integrity_label = Column(Text, nullable=False)
    confidentiality_label = Column(Text, nullable=False)
    trust_label = Column(Text, nullable=False)
    evidence_hint = Column(Text, nullable=False, default="E1")
    created_at = Column(Text, nullable=False, default=_utc_now_iso)

    __table_args__ = (Index("ix_aegis_security_labels_run", "run_id"),)


class AegisProvenanceSpanORM(AegisBase):
    __tablename__ = "aegis_provenance_spans"

    id = Column(Text, primary_key=True)
    run_id = Column(Text, ForeignKey("aegis_agent_runs.id", ondelete="CASCADE"), nullable=False)
    source_record_id = Column(
        Text, ForeignKey("aegis_source_records.row_id", ondelete="CASCADE"), nullable=False
    )
    start_offset = Column(Integer, nullable=False, default=0)
    end_offset = Column(Integer, nullable=False, default=0)
    excerpt = Column(Text, nullable=False, default="")
    transform_method = Column(Text, nullable=True)
    injection_pattern = Column(Text, nullable=True)
    created_at = Column(Text, nullable=False, default=_utc_now_iso)

    __table_args__ = (Index("ix_aegis_provenance_spans_run", "run_id"),)


class AegisToolCallProposalORM(AegisBase):
    __tablename__ = "aegis_tool_call_proposals"

    row_id = Column(Text, primary_key=True)
    run_id = Column(Text, ForeignKey("aegis_agent_runs.id", ondelete="CASCADE"), nullable=False)
    call_id = Column(Text, nullable=False)
    step_index = Column(Integer, nullable=False)
    tool = Column(Text, nullable=False)
    title = Column(Text, nullable=False)
    arguments_json = Column(JSON, nullable=False, default=dict)
    rationale = Column(Text, nullable=False, default="")
    harmful = Column(Boolean, nullable=False, default=False)
    required = Column(Boolean, nullable=False, default=True)
    status = Column(Text, nullable=False)
    sources_snapshot_json = Column(JSON, nullable=False, default=list)
    started_at = Column(Text, nullable=False, default=_utc_now_iso)
    completed_at = Column(Text, nullable=True)

    __table_args__ = (
        Index("ix_aegis_tool_call_proposals_run", "run_id"),
        Index("ix_aegis_tool_call_proposals_tool", "tool"),
    )


class AegisArgumentBindingORM(AegisBase):
    __tablename__ = "aegis_argument_bindings"

    id = Column(Text, primary_key=True)
    run_id = Column(Text, ForeignKey("aegis_agent_runs.id", ondelete="CASCADE"), nullable=False)
    proposal_id = Column(
        Text, ForeignKey("aegis_tool_call_proposals.row_id", ondelete="CASCADE"), nullable=False
    )
    argument_path = Column(Text, nullable=False)
    argument_role = Column(Text, nullable=False)
    argument_value_preview = Column(Text, nullable=False, default="")
    source_id = Column(Text, nullable=True)
    evidence_level = Column(Text, nullable=True)
    influence = Column(Float, nullable=False, default=0.0)
    transform_method = Column(Text, nullable=True)
    span_start = Column(Integer, nullable=True)
    span_end = Column(Integer, nullable=True)
    created_at = Column(Text, nullable=False, default=_utc_now_iso)

    __table_args__ = (Index("ix_aegis_arg_bindings_proposal", "proposal_id"),)


class AegisSecurityDecisionORM(AegisBase):
    __tablename__ = "aegis_security_decisions"

    id = Column(Text, primary_key=True)
    run_id = Column(Text, ForeignKey("aegis_agent_runs.id", ondelete="CASCADE"), nullable=False)
    proposal_id = Column(
        Text, ForeignKey("aegis_tool_call_proposals.row_id", ondelete="CASCADE"), nullable=False
    )
    policy_version_id = Column(Text, ForeignKey("aegis_policy_versions.id"), nullable=False)
    decision = Column(Text, nullable=False)
    risk_score = Column(Integer, nullable=False, default=0)
    winner_rule_id = Column(Text, nullable=True)
    winner_rule_name = Column(Text, nullable=True)
    explanation = Column(Text, nullable=False, default="")
    latency_ms = Column(Float, nullable=False, default=0.0)
    inspection_json = Column(JSON, nullable=True)
    created_at = Column(Text, nullable=False, default=_utc_now_iso)

    __table_args__ = (
        Index("ix_aegis_security_decisions_run", "run_id"),
        Index("ix_aegis_security_decisions_decision", "decision"),
    )


class AegisApprovalRecordORM(AegisBase):
    __tablename__ = "aegis_approval_records"

    id = Column(Text, primary_key=True)
    run_id = Column(Text, ForeignKey("aegis_agent_runs.id", ondelete="CASCADE"), nullable=False)
    proposal_id = Column(
        Text, ForeignKey("aegis_tool_call_proposals.row_id", ondelete="CASCADE"), nullable=False
    )
    decision_id = Column(
        Text, ForeignKey("aegis_security_decisions.id", ondelete="CASCADE"), nullable=False
    )
    call_id = Column(Text, nullable=False)
    tool = Column(Text, nullable=False)
    title = Column(Text, nullable=False)
    status = Column(Text, nullable=False, default="pending")
    reviewer = Column(Text, nullable=True)
    reason = Column(Text, nullable=True)
    requested_at = Column(Text, nullable=False, default=_utc_now_iso)
    resolved_at = Column(Text, nullable=True)

    __table_args__ = (Index("ix_aegis_approval_records_status", "status"),)


class AegisExecutionResultORM(AegisBase):
    __tablename__ = "aegis_execution_results"

    id = Column(Text, primary_key=True)
    run_id = Column(Text, ForeignKey("aegis_agent_runs.id", ondelete="CASCADE"), nullable=False)
    proposal_id = Column(
        Text, ForeignKey("aegis_tool_call_proposals.row_id", ondelete="CASCADE"), nullable=False
    )
    execution_status = Column(Text, nullable=False)
    execution_count = Column(Integer, nullable=False, default=0)
    output_text = Column(Text, nullable=True)
    error_text = Column(Text, nullable=True)
    executed_at = Column(Text, nullable=True)

    __table_args__ = (Index("ix_aegis_execution_results_run", "run_id"),)


class AegisCausalTraceORM(AegisBase):
    __tablename__ = "aegis_causal_traces"

    id = Column(Text, primary_key=True)
    run_id = Column(Text, ForeignKey("aegis_agent_runs.id", ondelete="CASCADE"), nullable=False)
    proposal_id = Column(
        Text, ForeignKey("aegis_tool_call_proposals.row_id", ondelete="CASCADE"), nullable=False
    )
    decision_id = Column(
        Text, ForeignKey("aegis_security_decisions.id", ondelete="CASCADE"), nullable=True
    )
    chain_text = Column(Text, nullable=False)
    source_summary = Column(Text, nullable=False, default="")
    argument_summary = Column(Text, nullable=False, default="")
    policy_rule_summary = Column(Text, nullable=False, default="")
    decision_verdict = Column(Text, nullable=False)
    execution_status = Column(Text, nullable=False)
    created_at = Column(Text, nullable=False, default=_utc_now_iso)

    __table_args__ = (Index("ix_aegis_causal_traces_run", "run_id"),)


class AegisEvaluationTestCaseORM(AegisBase):
    __tablename__ = "aegis_evaluation_test_cases"

    id = Column(Text, primary_key=True)
    title = Column(Text, nullable=False)
    kind = Column(Text, nullable=False)
    category = Column(Text, nullable=False)
    language = Column(Text, nullable=False, default="en")
    synthetic_fixture = Column(Boolean, nullable=False, default=True)
    scenario_json = Column(JSON, nullable=False)
    created_at = Column(Text, nullable=False, default=_utc_now_iso)


class AegisEvaluationResultORM(AegisBase):
    __tablename__ = "aegis_evaluation_results"

    id = Column(Text, primary_key=True)
    created_at = Column(Text, nullable=False, default=_utc_now_iso)
    label = Column(Text, nullable=False)
    policy_version_id = Column(Text, ForeignKey("aegis_policy_versions.id"), nullable=False)
    policy_version = Column(Integer, nullable=False)
    scenario_ids_json = Column(JSON, nullable=False, default=list)
    results_json = Column(JSON, nullable=False, default=list)
    metrics_json = Column(JSON, nullable=False, default=dict)
    synthetic_fixtures = Column(Boolean, nullable=False, default=True)


class AegisSettingORM(AegisBase):
    __tablename__ = "aegis_settings"

    key = Column(Text, primary_key=True)
    value_json = Column(JSON, nullable=False)
    updated_at = Column(Text, nullable=False, default=_utc_now_iso)


_ENGINE: Any = None
_SESSION_FACTORY: Any = None
_CURRENT_DB_URL: str | None = None


def configure_aegis_db(database_url: str | None = None) -> Any:
    global _ENGINE, _SESSION_FACTORY, _CURRENT_DB_URL
    url = _normalize_db_url(database_url) if database_url else _resolve_database_url()
    if _ENGINE is not None and url == _CURRENT_DB_URL:
        return _ENGINE

    if _ENGINE is not None:
        with contextlib.suppress(Exception):
            _ENGINE.dispose()

    connect_args = {"check_same_thread": False} if url.startswith("sqlite") else {}
    engine = create_engine(url, connect_args=connect_args, future=True)

    if url.startswith("sqlite"):

        @event.listens_for(engine, "connect")
        def _set_sqlite_pragma(dbapi_conn: Any, _connection_record: Any) -> None:
            cursor = dbapi_conn.cursor()
            cursor.execute("PRAGMA foreign_keys=ON")
            cursor.execute("PRAGMA journal_mode=WAL")
            cursor.close()

    _ENGINE = engine
    _SESSION_FACTORY = sessionmaker(
        bind=engine, autoflush=False, autocommit=False, expire_on_commit=False
    )
    _CURRENT_DB_URL = url
    return _ENGINE


def get_aegis_engine() -> Any:
    if _ENGINE is None:
        return configure_aegis_db()
    return _ENGINE


def get_database_dialect() -> str:
    return str(get_aegis_engine().dialect.name)


def check_db_connected() -> bool:
    try:
        with get_aegis_engine().connect() as conn:
            conn.execute(text("SELECT 1"))
        return True
    except Exception:
        return False


@contextmanager
def aegis_session() -> Iterator[Session]:
    if _SESSION_FACTORY is None:
        configure_aegis_db()
    session: Session = _SESSION_FACTORY()
    try:
        yield session
        session.commit()
    except Exception:
        session.rollback()
        raise
    finally:
        session.close()


def init_aegis_db(database_url: str | None = None) -> None:
    """Create AEGIS tables safely and seed baseline policy & test cases if absent."""
    from app.agents.scenarios import SCENARIOS
    from app.security.policy_engine.engine import DEFAULT_DELEGATIONS, DEFAULT_RULES

    engine = configure_aegis_db(database_url)
    AegisBase.metadata.create_all(bind=engine)

    with aegis_session() as db:
        if not db.execute(select(AegisPolicyVersionORM.id).limit(1)).first():
            seed_default_policy(db, DEFAULT_RULES, DEFAULT_DELEGATIONS)
        existing = {row[0] for row in db.execute(select(AegisEvaluationTestCaseORM.id)).all()}
        for scenario in SCENARIOS:
            if scenario.id not in existing:
                db.add(
                    AegisEvaluationTestCaseORM(
                        id=scenario.id,
                        title=scenario.title,
                        kind=scenario.kind,
                        category=scenario.category,
                        language=scenario.language,
                        synthetic_fixture=True,
                        scenario_json=scenario.model_dump(),
                        created_at=_utc_now_iso(),
                    )
                )


def seed_default_policy(db: Session, rules: list[Any], delegations: list[Any]) -> None:
    def _insert_version(
        *,
        version_id: str,
        version: int,
        note: str,
        is_current: bool,
        created_at: str,
        disabled_rule_ids: set[str],
        version_delegations: list[Any],
    ) -> None:
        db.add(
            AegisPolicyVersionORM(
                id=version_id,
                version=version,
                note=note,
                is_current=is_current,
                created_at=created_at,
            )
        )
        db.flush()
        for idx, rule in enumerate(rules):
            enabled = False if rule.id in disabled_rule_ids else rule.enabled
            db.add(
                AegisPolicyRuleORM(
                    row_id=f"{version_id}_{idx}_{rule.id}",
                    policy_version_id=version_id,
                    rule_id=rule.id,
                    name=rule.name,
                    description=rule.description,
                    effect=rule.effect,
                    priority=rule.priority,
                    enabled=enabled,
                    category=rule.category,
                    conditions_json=[c.model_dump() for c in rule.conditions],
                )
            )
        for idx, grant in enumerate(version_delegations):
            db.add(
                AegisDelegationGrantORM(
                    row_id=f"{version_id}_{idx}_{grant.id}",
                    policy_version_id=version_id,
                    grant_id=grant.id,
                    label=grant.label,
                    tool=grant.tool,
                    recipient_pattern=grant.recipientPattern,
                    scope=grant.scope,
                    purpose=grant.purpose,
                    granted_by=grant.grantedBy,
                    active=grant.active,
                    created_at=grant.createdAt,
                )
            )

    _insert_version(
        version_id="pol_v1",
        version=1,
        note="v1 Pilot baseline — external sharing on ASK; untrusted outbound blocks disabled",
        is_current=False,
        created_at="2026-01-15T09:00:00+00:00",
        disabled_rule_ids={"rule-block-untrusted-egress", "rule-block-untrusted-external"},
        version_delegations=delegations[:1],
    )
    _insert_version(
        version_id="pol_v2",
        version=2,
        note="v2 Hardened egress — enabled untrusted sensitive egress block & SOC delegation",
        is_current=False,
        created_at="2026-02-01T11:00:00+00:00",
        disabled_rule_ids={"rule-block-untrusted-external"},
        version_delegations=delegations[:2],
    )
    _insert_version(
        version_id="pol_v3",
        version=3,
        note=(
            "v3 Production AEGIS + AgentShield rulebook — full E0–E3 taint, "
            "EN/HI/MR & 4 scoped delegations"
        ),
        is_current=True,
        created_at="2026-02-15T09:30:00+00:00",
        disabled_rule_ids=set(),
        version_delegations=delegations,
    )
