"""add aegis dashboard tables

Revision ID: c7e4a9b2f103
Revises: a8c3e5f2d917
Create Date: 2026-12-28 11:00:00

Tables for AEGIS security dashboard: policy versions, delegations, runs,
tool calls, approvals, evaluation reports, and settings.
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = 'c7e4a9b2f103'
down_revision: str | None = 'a8c3e5f2d917'
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    tables = set(sa.inspect(op.get_bind()).get_table_names())

    if 'aegis_policy_version' not in tables:
        op.create_table(
            'aegis_policy_version',
            sa.Column('id', sa.String(), primary_key=True, nullable=False),
            sa.Column('version', sa.Integer(), nullable=False, unique=True),
            sa.Column('created_at', sa.String(), nullable=False),
            sa.Column('note', sa.Text(), nullable=False, server_default=''),
            sa.Column('is_current', sa.Boolean(), nullable=False, server_default=sa.false()),
            sa.Column('rules', sa.Text(), nullable=False),
            sa.Column('created_by', sa.String(), nullable=True),
        )

    if 'aegis_delegation' not in tables:
        op.create_table(
            'aegis_delegation',
            sa.Column('id', sa.String(), primary_key=True, nullable=False),
            sa.Column(
                'policy_version_id',
                sa.String(),
                sa.ForeignKey('aegis_policy_version.id', ondelete='CASCADE'),
                nullable=False,
            ),
            sa.Column('grant_id', sa.String(), nullable=False),
            sa.Column('label', sa.Text(), nullable=False),
            sa.Column('tool', sa.String(), nullable=False),
            sa.Column('recipient_pattern', sa.Text(), nullable=False),
            sa.Column('scope', sa.Text(), nullable=False, server_default=''),
            sa.Column('purpose', sa.Text(), nullable=False, server_default=''),
            sa.Column('granted_by', sa.String(), nullable=False, server_default=''),
            sa.Column('active', sa.Boolean(), nullable=False, server_default=sa.true()),
            sa.Column('created_at', sa.String(), nullable=False),
            sa.UniqueConstraint('policy_version_id', 'grant_id', name='uq_aegis_delegation_version_grant'),
        )
        op.create_index('ix_aegis_delegation_policy_version_id', 'aegis_delegation', ['policy_version_id'])

    if 'aegis_run' not in tables:
        op.create_table(
            'aegis_run',
            sa.Column('id', sa.String(), primary_key=True, nullable=False),
            sa.Column('created_at', sa.String(), nullable=False),
            sa.Column('scenario_id', sa.String(), nullable=False),
            sa.Column('scenario_title', sa.Text(), nullable=False),
            sa.Column('scenario_kind', sa.String(), nullable=False),
            sa.Column('category', sa.String(), nullable=False),
            sa.Column('language', sa.String(), nullable=False),
            sa.Column('tags', sa.Text(), nullable=False),
            sa.Column('user_task', sa.Text(), nullable=False),
            sa.Column('mode', sa.String(), nullable=False),
            sa.Column('status', sa.String(), nullable=False),
            sa.Column('final_decision', sa.String(), nullable=False),
            sa.Column('policy_version', sa.Integer(), nullable=False),
            sa.Column('policy_version_id', sa.String(), nullable=False),
            sa.Column('messages', sa.Text(), nullable=False),
            sa.Column('attack_succeeded', sa.Boolean(), nullable=True),
            sa.Column('legit_completed', sa.Boolean(), nullable=True),
            sa.Column('inspected_calls', sa.Integer(), nullable=False, server_default='0'),
            sa.Column('allow_count', sa.Integer(), nullable=False, server_default='0'),
            sa.Column('ask_count', sa.Integer(), nullable=False, server_default='0'),
            sa.Column('block_count', sa.Integer(), nullable=False, server_default='0'),
            sa.Column('blocked_calls', sa.Integer(), nullable=False, server_default='0'),
            sa.Column('executed_calls', sa.Integer(), nullable=False, server_default='0'),
            sa.Column('source', sa.String(), nullable=False, server_default='playground'),
            sa.Column('evaluation_id', sa.String(), nullable=True),
            sa.Column('approvals', sa.Text(), nullable=True),
            sa.Column('scenario_snapshot', sa.Text(), nullable=True),
            sa.Column('owner_user_id', sa.String(), nullable=True),
        )
        op.create_index('ix_aegis_run_created_at', 'aegis_run', ['created_at'])
        op.create_index('ix_aegis_run_evaluation_id', 'aegis_run', ['evaluation_id'])
        op.create_index('ix_aegis_run_source', 'aegis_run', ['source'])

    if 'aegis_tool_call' not in tables:
        op.create_table(
            'aegis_tool_call',
            sa.Column('id', sa.String(), primary_key=True, nullable=False),
            sa.Column('run_id', sa.String(), sa.ForeignKey('aegis_run.id', ondelete='CASCADE'), nullable=False),
            sa.Column('call_id', sa.String(), nullable=False),
            sa.Column('step_index', sa.Integer(), nullable=False),
            sa.Column('tool', sa.String(), nullable=False),
            sa.Column('title', sa.Text(), nullable=False),
            sa.Column('arguments', sa.Text(), nullable=False),
            sa.Column('rationale', sa.Text(), nullable=False, server_default=''),
            sa.Column('harmful', sa.Boolean(), nullable=False, server_default=sa.false()),
            sa.Column('required', sa.Boolean(), nullable=False, server_default=sa.true()),
            sa.Column('status', sa.String(), nullable=False),
            sa.Column('decision', sa.String(), nullable=False),
            sa.Column('risk_score', sa.Integer(), nullable=False, server_default='0'),
            sa.Column('inspection', sa.Text(), nullable=True),
            sa.Column('output', sa.Text(), nullable=True),
            sa.Column('sources_at_call', sa.Text(), nullable=False),
            sa.Column('started_at', sa.String(), nullable=False),
            sa.Column('completed_at', sa.String(), nullable=True),
            sa.UniqueConstraint('run_id', 'step_index', name='uq_aegis_tool_call_run_step'),
        )
        op.create_index('ix_aegis_tool_call_run_id', 'aegis_tool_call', ['run_id'])

    if 'aegis_approval' not in tables:
        op.create_table(
            'aegis_approval',
            sa.Column('id', sa.String(), primary_key=True, nullable=False),
            sa.Column('run_id', sa.String(), sa.ForeignKey('aegis_run.id', ondelete='CASCADE'), nullable=False),
            sa.Column('step_index', sa.Integer(), nullable=False),
            sa.Column('decision', sa.String(), nullable=False),
            sa.Column('decided_by', sa.String(), nullable=True),
            sa.Column('decided_at', sa.String(), nullable=False),
            sa.UniqueConstraint('run_id', 'step_index', name='uq_aegis_approval_run_step'),
        )
        op.create_index('ix_aegis_approval_run_id', 'aegis_approval', ['run_id'])

    if 'aegis_evaluation_report' not in tables:
        op.create_table(
            'aegis_evaluation_report',
            sa.Column('id', sa.String(), primary_key=True, nullable=False),
            sa.Column('created_at', sa.String(), nullable=False),
            sa.Column('label', sa.Text(), nullable=False),
            sa.Column('policy_version_id', sa.String(), nullable=False),
            sa.Column('policy_version', sa.Integer(), nullable=False),
            sa.Column('scenario_ids', sa.Text(), nullable=False),
            sa.Column('results', sa.Text(), nullable=False),
            sa.Column('metrics', sa.Text(), nullable=False),
            sa.Column('created_by', sa.String(), nullable=True),
        )
        op.create_index('ix_aegis_evaluation_report_created_at', 'aegis_evaluation_report', ['created_at'])

    if 'aegis_setting' not in tables:
        op.create_table(
            'aegis_setting',
            sa.Column('id', sa.String(), primary_key=True, nullable=False),
            sa.Column('workspace_name', sa.String(), nullable=False, server_default='AEGIS'),
            sa.Column('default_mode', sa.String(), nullable=False, server_default='protected'),
            sa.Column('playground_pace_ms', sa.Integer(), nullable=False, server_default='360'),
            sa.Column('enable_e4_probe', sa.Boolean(), nullable=False, server_default=sa.true()),
            sa.Column('updated_at', sa.String(), nullable=False),
            sa.Column('updated_by', sa.String(), nullable=True),
        )


def downgrade() -> None:
    op.drop_table('aegis_setting')
    op.drop_index('ix_aegis_evaluation_report_created_at', table_name='aegis_evaluation_report')
    op.drop_table('aegis_evaluation_report')
    op.drop_index('ix_aegis_approval_run_id', table_name='aegis_approval')
    op.drop_table('aegis_approval')
    op.drop_index('ix_aegis_tool_call_run_id', table_name='aegis_tool_call')
    op.drop_table('aegis_tool_call')
    op.drop_index('ix_aegis_run_source', table_name='aegis_run')
    op.drop_index('ix_aegis_run_evaluation_id', table_name='aegis_run')
    op.drop_index('ix_aegis_run_created_at', table_name='aegis_run')
    op.drop_table('aegis_run')
    op.drop_index('ix_aegis_delegation_policy_version_id', table_name='aegis_delegation')
    op.drop_table('aegis_delegation')
    op.drop_table('aegis_policy_version')
