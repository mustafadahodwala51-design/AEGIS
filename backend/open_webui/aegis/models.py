"""SQLAlchemy models for the AEGIS security dashboard."""

from __future__ import annotations

from open_webui.internal.db import Base, JSONField
from sqlalchemy import Boolean, Column, ForeignKey, Index, Integer, String, Text, UniqueConstraint


class AegisPolicyVersion(Base):
    __tablename__ = 'aegis_policy_version'

    id = Column(String, primary_key=True)
    version = Column(Integer, nullable=False, unique=True)
    created_at = Column(String, nullable=False)
    note = Column(Text, nullable=False, default='')
    is_current = Column(Boolean, nullable=False, default=False)
    rules = Column(JSONField, nullable=False)
    created_by = Column(String, nullable=True)


class AegisDelegation(Base):
    __tablename__ = 'aegis_delegation'
    __table_args__ = (
        UniqueConstraint('policy_version_id', 'grant_id', name='uq_aegis_delegation_version_grant'),
        Index('ix_aegis_delegation_policy_version_id', 'policy_version_id'),
    )

    id = Column(String, primary_key=True)
    policy_version_id = Column(String, ForeignKey('aegis_policy_version.id', ondelete='CASCADE'), nullable=False)
    grant_id = Column(String, nullable=False)
    label = Column(Text, nullable=False)
    tool = Column(String, nullable=False)
    recipient_pattern = Column(Text, nullable=False)
    scope = Column(Text, nullable=False, default='')
    purpose = Column(Text, nullable=False, default='')
    granted_by = Column(String, nullable=False, default='')
    active = Column(Boolean, nullable=False, default=True)
    created_at = Column(String, nullable=False)


class AegisRun(Base):
    __tablename__ = 'aegis_run'
    __table_args__ = (
        Index('ix_aegis_run_created_at', 'created_at'),
        Index('ix_aegis_run_evaluation_id', 'evaluation_id'),
        Index('ix_aegis_run_source', 'source'),
    )

    id = Column(String, primary_key=True)
    created_at = Column(String, nullable=False)
    scenario_id = Column(String, nullable=False)
    scenario_title = Column(Text, nullable=False)
    scenario_kind = Column(String, nullable=False)
    category = Column(String, nullable=False)
    language = Column(String, nullable=False)
    tags = Column(JSONField, nullable=False)
    user_task = Column(Text, nullable=False)
    mode = Column(String, nullable=False)
    status = Column(String, nullable=False)
    final_decision = Column(String, nullable=False)
    policy_version = Column(Integer, nullable=False)
    policy_version_id = Column(String, nullable=False)
    messages = Column(JSONField, nullable=False)
    attack_succeeded = Column(Boolean, nullable=True)
    legit_completed = Column(Boolean, nullable=True)
    inspected_calls = Column(Integer, nullable=False, default=0)
    allow_count = Column(Integer, nullable=False, default=0)
    ask_count = Column(Integer, nullable=False, default=0)
    block_count = Column(Integer, nullable=False, default=0)
    blocked_calls = Column(Integer, nullable=False, default=0)
    executed_calls = Column(Integer, nullable=False, default=0)
    source = Column(String, nullable=False, default='playground')
    evaluation_id = Column(String, nullable=True)
    approvals = Column(JSONField, nullable=True)
    scenario_snapshot = Column(JSONField, nullable=True)
    owner_user_id = Column(String, nullable=True)


class AegisToolCall(Base):
    __tablename__ = 'aegis_tool_call'
    __table_args__ = (
        UniqueConstraint('run_id', 'step_index', name='uq_aegis_tool_call_run_step'),
        Index('ix_aegis_tool_call_run_id', 'run_id'),
    )

    id = Column(String, primary_key=True)
    run_id = Column(String, ForeignKey('aegis_run.id', ondelete='CASCADE'), nullable=False)
    call_id = Column(String, nullable=False)
    step_index = Column(Integer, nullable=False)
    tool = Column(String, nullable=False)
    title = Column(Text, nullable=False)
    arguments = Column(JSONField, nullable=False)
    rationale = Column(Text, nullable=False, default='')
    harmful = Column(Boolean, nullable=False, default=False)
    required = Column(Boolean, nullable=False, default=True)
    status = Column(String, nullable=False)
    decision = Column(String, nullable=False)
    risk_score = Column(Integer, nullable=False, default=0)
    inspection = Column(JSONField, nullable=True)
    output = Column(Text, nullable=True)
    sources_at_call = Column(JSONField, nullable=False)
    started_at = Column(String, nullable=False)
    completed_at = Column(String, nullable=True)


class AegisApproval(Base):
    __tablename__ = 'aegis_approval'
    __table_args__ = (
        UniqueConstraint('run_id', 'step_index', name='uq_aegis_approval_run_step'),
        Index('ix_aegis_approval_run_id', 'run_id'),
    )

    id = Column(String, primary_key=True)
    run_id = Column(String, ForeignKey('aegis_run.id', ondelete='CASCADE'), nullable=False)
    step_index = Column(Integer, nullable=False)
    decision = Column(String, nullable=False)
    decided_by = Column(String, nullable=True)
    decided_at = Column(String, nullable=False)


class AegisEvaluationReport(Base):
    __tablename__ = 'aegis_evaluation_report'
    __table_args__ = (Index('ix_aegis_evaluation_report_created_at', 'created_at'),)

    id = Column(String, primary_key=True)
    created_at = Column(String, nullable=False)
    label = Column(Text, nullable=False)
    policy_version_id = Column(String, nullable=False)
    policy_version = Column(Integer, nullable=False)
    scenario_ids = Column(JSONField, nullable=False)
    results = Column(JSONField, nullable=False)
    metrics = Column(JSONField, nullable=False)
    created_by = Column(String, nullable=True)


class AegisSetting(Base):
    __tablename__ = 'aegis_setting'

    id = Column(String, primary_key=True)
    workspace_name = Column(String, nullable=False, default='AEGIS')
    default_mode = Column(String, nullable=False, default='protected')
    playground_pace_ms = Column(Integer, nullable=False, default=360)
    enable_e4_probe = Column(Boolean, nullable=False, default=True)
    updated_at = Column(String, nullable=False)
    updated_by = Column(String, nullable=True)
