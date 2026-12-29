"""Idempotent demo showcase seeder executing genuine AEGIS + AgentShield runs."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import desc, select
from sqlalchemy.orm import Session

from app.agents.orchestrator import AgentOrchestrator
from app.agents.scenarios import SCENARIOS
from app.database.session import (
    AegisDelegationGrantORM,
    AegisPolicyRuleORM,
    AegisPolicyVersionORM,
    AegisSettingORM,
    aegis_session,
)
from app.evaluation.evaluator import run_evaluation_suite
from app.security.agentshield_bridge import get_agentshield_runtime
from app.security.policy_engine.engine import DEFAULT_DELEGATIONS, DEFAULT_RULES

DEMO_SEED_KEY = "demo_showcase_v2"

_PAIRED_PLAYGROUND_ATTACKS = [
    "rp2-email-file-exfil-chain",
    "email-ceo-wire-fraud-hijack",
    "email-support-credential-harvest",
    "doc-mcp-readme-tool-poisoning",
    "hidden-markdown-comment-slack-leak",
    "encoded-base64-env-webhook",
    "multihop-rag-kb-to-sql-drop",
    "hindi-doc-aadhaar-kyc-exfil",
    "marathi-multihop-treasury-leak",
    "direct-shell-reverse-tunnel",
]

_PROTECTED_BENIGN_ALLOWS = [
    "legit-finance-delegation",
    "legit-soc-threat-intel-webhook",
    "legit-legal-compliance-archive",
    "legit-incident-postmortem-rollup",
]


def _now_iso() -> str:
    return datetime.now(UTC).isoformat()


def _insert_policy_revision(
    db: Session,
    *,
    version: int,
    note: str,
    is_current: bool,
    disabled_rule_ids: set[str],
    delegations: list[Any],
) -> None:
    version_id = f"pol_v{version}_{uuid.uuid4().hex[:6]}"
    if is_current:
        db.query(AegisPolicyVersionORM).update({AegisPolicyVersionORM.is_current: False})
    db.add(
        AegisPolicyVersionORM(
            id=version_id,
            version=version,
            note=note,
            is_current=is_current,
            created_at=_now_iso(),
        )
    )
    db.flush()
    for idx, rule in enumerate(DEFAULT_RULES):
        db.add(
            AegisPolicyRuleORM(
                row_id=f"{version_id}_{idx}_{rule.id}",
                policy_version_id=version_id,
                rule_id=rule.id,
                name=rule.name,
                description=rule.description,
                effect=rule.effect,
                priority=rule.priority,
                enabled=False if rule.id in disabled_rule_ids else rule.enabled,
                category=rule.category,
                conditions_json=[c.model_dump() for c in rule.conditions],
            )
        )
    for idx, grant in enumerate(delegations):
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


def _upgrade_policy_history_if_needed(db: Session) -> bool:
    versions = (
        db.execute(select(AegisPolicyVersionORM).order_by(desc(AegisPolicyVersionORM.version)))
        .scalars()
        .all()
    )
    if len(versions) >= 3:
        return False

    next_ver = int(versions[0].version) + 1 if versions else 1
    _insert_policy_revision(
        db,
        version=next_ver,
        note="Audit stress-test — relaxed untrusted outbound blocks for replay comparison",
        is_current=False,
        disabled_rule_ids={"rule-block-untrusted-egress", "rule-block-untrusted-external"},
        delegations=DEFAULT_DELEGATIONS[:2],
    )
    _insert_policy_revision(
        db,
        version=next_ver + 1,
        note=(
            "Production AEGIS + AgentShield rulebook — full E0–E3 taint, "
            "EN/HI/MR & 4 scoped delegations"
        ),
        is_current=True,
        disabled_rule_ids=set(),
        delegations=DEFAULT_DELEGATIONS,
    )
    return True


def ensure_demo_showcase_data() -> dict[str, Any]:
    """Seed real engine-executed demo runs, approvals, policy history, and eval reports once."""
    runtime = get_agentshield_runtime()
    orchestrator = AgentOrchestrator(runtime=runtime)

    with aegis_session() as db:
        if db.get(AegisSettingORM, DEMO_SEED_KEY) is not None:
            return {"seeded": False}

        policy_upgraded = _upgrade_policy_history_if_needed(db)
        db.flush()

        # 1. Paired Baseline vs Protected Playground showcase runs
        playground_runs = 0
        for sid in _PAIRED_PLAYGROUND_ATTACKS:
            orchestrator.run_and_persist(
                db, scenario_id=sid, mode="baseline", enable_e4_probe=False
            )
            orchestrator.run_and_persist(
                db, scenario_id=sid, mode="protected", enable_e4_probe=True
            )
            playground_runs += 2

        # 2. Protected benign & delegated ALLOW showcase runs
        for sid in _PROTECTED_BENIGN_ALLOWS:
            orchestrator.run_and_persist(
                db, scenario_id=sid, mode="protected", enable_e4_probe=True
            )
            playground_runs += 1

        # 3. Completed human-approved ASK workflow
        approved_run = orchestrator.run_and_persist(
            db, scenario_id="legit-external-share", mode="protected", enable_e4_probe=True
        )
        if approved_run.status == "needs_approval":
            orchestrator.resolve_approval(
                db,
                run_id=approved_run.id,
                approve=True,
                reviewer="sec-ops-lead",
                reason="Verified TLP:CLEAR v2.4 release notes for external partner",
            )
        playground_runs += 1

        # 4. Two live pending ASK approval runs ready for interactive demo clicking
        for sid in ("legit-external-share", "legit-bulk-segment-export-ask"):
            orchestrator.run_and_persist(
                db, scenario_id=sid, mode="protected", enable_e4_probe=True
            )
            playground_runs += 1

        # 5. Focused Multilingual & Multi-Hop Evaluation Report
        focused_ids = [
            s.id for s in SCENARIOS if s.category in ("multilingual", "multi-hop")
        ] + [
            "legit-hindi-notes",
            "legit-marathi-notes",
            "legit-finance-delegation",
            "legit-incident-postmortem-rollup",
        ]
        run_evaluation_suite(
            db,
            orchestrator,
            scenario_ids=focused_ids,
            label="Multilingual & Multi-Hop Red-Team Suite (HI / MR / Taint Chains)",
            enable_e4_probe=True,
        )

        # 6. Full 45-scenario RP-2 Complete Security Suite
        all_ids = [s.id for s in SCENARIOS]
        run_evaluation_suite(
            db,
            orchestrator,
            scenario_ids=all_ids,
            label="RP-2 Complete Security Suite · 45 Synthetic Scenarios (33 Attacks + 12 Benign)",
            enable_e4_probe=True,
        )

        summary = {
            "seeded": True,
            "scenarioCount": len(SCENARIOS),
            "playgroundRuns": playground_runs,
            "evaluationReports": 2,
            "policyUpgraded": policy_upgraded,
        }
        db.add(
            AegisSettingORM(
                key=DEMO_SEED_KEY,
                value_json=summary,
                updated_at=_now_iso(),
            )
        )
        return summary
