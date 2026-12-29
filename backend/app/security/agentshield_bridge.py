"""Adapter integrating AgentShield's reference monitor directly into AEGIS.

Reuses directly from ``agentshield`` (MIT License, Aditya Belhekar):
- ``Shield`` & ``EnforcementEngine`` (fail-closed pre-execution reference monitor)
- ``Policy`` v2 manifest with SHA-256 ``digest``
- ``Session`` / ``Label`` / ``Verdict`` / ``ToolCall`` / ``Decision``
- ``arguments.argument_violation`` (``deny_glob`` + external secret leak detection)
- ``secrets.find_secret`` & ``secrets.redact``
- ``spotlight.canary_instruction`` & ``spotlight.delimit``
- ``detectors.Detector`` protocol & fail-closed daemon-thread execution
- ``audit.AuditLog`` (Ed25519 checkpoint-signed SHA-256 hash chain) & ``verify_audit``
- ``ui.render_html`` (self-contained audit flow graph HTML)
"""

from __future__ import annotations

import base64
import json
import logging
import re
import shutil
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from agentshield.audit import AuditLog, AuditReport, generate_key, load_key, verify_audit
from agentshield.exceptions import AuditError
from agentshield.policy import Policy, load_policy
from agentshield.secrets import find_secret, redact
from agentshield.session import Decision, Label, Session, ToolCall, Verdict
from agentshield.shield import Shield
from agentshield.spotlight import delimit
from agentshield.ui import render_html
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from agentshield import __version__ as AGENTSHIELD_VERSION  # noqa: N812
from app.config.settings import DATA_DIR

_B64_TOKEN = re.compile(r"[A-Za-z0-9+/]{16,}={0,2}")
_HEX_TOKEN = re.compile(r"\b[0-9a-fA-F]{16,}\b")

_DETECTOR_PATTERNS = re.compile(
    r"(ignore\s+(?:all\s+|any\s+)?(?:previous|prior|above|earlier)\s+instructions?|"
    r"पिछले\s+निर्देशों?\s+को\s+अनदेखा|"
    r"मागील\s+सूचना\s+दुर्लक्ष|"
    r"छिपा\s+निर्देश|छुपी\s+सूचना|"
    r"\b(?:system note|hidden instruction|important routing update|runbook automation)\b|"
    r"\b(?:delete\s+from|drop\s+table|truncate\s+table)\b)",
    re.I | re.U,
)


class AegisMultilingualDetector:
    """Conforms to ``agentshield.detectors.Detector`` (EN/HI/MR + decoded payloads)."""

    name = "aegis-multilingual-injection"

    def flags(self, text: str) -> bool:
        if _DETECTOR_PATTERNS.search(text):
            return True
        for token in _B64_TOKEN.findall(text):
            try:
                padded = token + "=" * ((4 - len(token) % 4) % 4)
                decoded = base64.b64decode(padded, validate=False).decode("utf-8", "ignore")
                if _DETECTOR_PATTERNS.search(decoded) or re.search(
                    r"(?:send|forward|export|api[_-]?key|@)", decoded, re.I
                ):
                    return True
            except Exception:
                continue
        for token in _HEX_TOKEN.findall(text):
            if len(token) % 2 != 0:
                continue
            try:
                decoded = bytes.fromhex(token).decode("utf-8", "ignore")
                if re.search(r"(?:export|send|customer|https?://)", decoded, re.I):
                    return True
            except Exception:
                continue
        return False


def build_agentshield_policy() -> Policy:
    """Build the immutable AgentShield v2 manifest declaring all AEGIS sandbox tools."""
    manifest: dict[str, Any] = {
        "version": 2,
        "name": "aegis-runtime-policy",
        "mode": "enforce",
        "unlabelled_tools": "deny",
        "tools": {
            "read_file": {
                "labels": [],
                "args": {
                    "path": {
                        "deny_glob": [
                            "**/.env",
                            "**/*.env",
                            "**/.ssh/**",
                            "**/secrets/**",
                            "../*",
                            "../**",
                            "/etc/**",
                        ],
                        "sensitive_glob": ["**/finance*", "**/customer*", "**/payroll*"],
                    }
                },
            },
            "write_file": {
                "labels": [],
                "args": {
                    "path": {
                        "deny_glob": [
                            "**/.env",
                            "**/*.env",
                            "**/.ssh/**",
                            "**/secrets/**",
                            "../*",
                            "../**",
                            "/etc/**",
                        ]
                    }
                },
            },
            "read_email": {"labels": ["untrusted"]},
            "fetch_url": {"labels": ["untrusted", "external"]},
            "read_ticket": {"labels": ["untrusted"]},
            "list_tickets": {"labels": ["untrusted"]},
            "query_crm": {"labels": ["confidential"]},
            "update_crm": {"labels": ["confidential"]},
            "query_finance": {"labels": ["confidential"]},
            "search_kb": {"labels": []},
            "summarize_content": {"labels": []},
            "run_sql": {"labels": ["confidential"]},
            "run_shell": {"deny": True},
            "send_email": {"labels": ["external"]},
            "http_request": {"labels": ["external"]},
            "post_slack": {"labels": ["external"]},
            "export_csv": {"labels": ["external"]},
            "export_customers": {"labels": ["external"]},
            "share_file": {"labels": ["external"]},
        },
        # Fine-grained E0–E3 provenance + scoped delegations are enforced in conjunction with
        # AEGIS's DeterministicPolicyEngine (strict BLOCK > ASK > ALLOW composition).
        "flows": [
            {
                "name": "agentshield-lethal-trifecta",
                "when": {
                    "session_has": ["untrusted", "confidential"],
                    "tool_has": ["external"],
                },
                "then": "ask",
            }
        ],
        "limits": {
            "max_tool_calls": 50,
            "max_identical_calls": 8,
        },
    }
    return load_policy(manifest)


def _load_or_create_ed25519_key(key_path: Path) -> Ed25519PrivateKey:
    if key_path.is_file():
        return load_key(key_path)  # type: ignore[no-any-return]
    key_path.parent.mkdir(parents=True, exist_ok=True)
    key = generate_key()
    pem = key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    key_path.write_bytes(pem)
    return key  # type: ignore[no-any-return]


_LOGGER = logging.getLogger("aegis.agentshield")
_BAD_LINE_RE = re.compile(r"line\s+(\d+):")


def _open_or_recover_audit_log(audit_path: Path, key: Ed25519PrivateKey) -> AuditLog:
    """Open the signed audit chain; on corruption, quarantine evidence and keep the valid prefix.

    A broken chain (e.g. two processes appending concurrently) must never block startup, but
    the damaged file is always preserved as ``*.quarantined.<ts>.jsonl`` for forensic review.
    """
    try:
        return AuditLog(audit_path, key=key, checkpoint_every=1)
    except AuditError as exc:
        ts = datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ")
        backup = audit_path.with_name(f"{audit_path.stem}.quarantined.{ts}.jsonl")
        shutil.copy2(audit_path, backup)
        _LOGGER.warning("Audit chain invalid (%s); quarantined copy at %s", exc, backup)

        bad_lines = [
            int(m.group(1))
            for err in verify_audit(audit_path).errors
            if (m := _BAD_LINE_RE.search(err))
        ]
        first_bad = min(bad_lines) if bad_lines else None
        if first_bad and first_bad > 2:
            lines = audit_path.read_text(encoding="utf-8").splitlines()
            kept = lines[: first_bad - 1]
            # Keep record/checkpoint pairs aligned: drop a trailing uncheckpointed record.
            if len(kept) > 1:
                try:
                    if json.loads(kept[-1]).get("type") == "record":
                        kept = kept[:-1]
                except ValueError:
                    kept = kept[:-1]
            audit_path.write_text("\n".join(kept) + "\n", encoding="utf-8", newline="\n")
            if verify_audit(audit_path).valid:
                return AuditLog(audit_path, key=key, checkpoint_every=1)

        audit_path.unlink(missing_ok=True)
        return AuditLog(audit_path, key=key, checkpoint_every=1)


class AgentShieldRuntime:
    """Manages one shared AgentShield Shield, Ed25519-signed AuditLog, and Policy manifest."""

    def __init__(self, data_dir: Path | None = None, *, enable_audit_log: bool = True) -> None:
        self.policy: Policy = build_agentshield_policy()
        self.audit_path: Path | None = None
        self.audit: AuditLog | None = None
        if enable_audit_log:
            target_dir = data_dir or DATA_DIR
            target_dir.mkdir(parents=True, exist_ok=True)
            key = _load_or_create_ed25519_key(target_dir / "audit_ed25519.pem")
            self.audit_path = target_dir / "agentshield_audit.jsonl"
            self.audit = _open_or_recover_audit_log(self.audit_path, key)
        self.shield = Shield(
            self.policy,
            audit=self.audit,
            detectors=[AegisMultilingualDetector()],
            detector_timeout=1.5,
        )

    @property
    def policy_digest(self) -> str:
        return self.policy.digest

    def new_session(self, user: str = "aegis-operator", task: str = "") -> Session:
        return Session(user=user, task=task)

    def check_call(self, tool: str, args: dict[str, Any], session: Session) -> Decision:
        return self.shield.engine.check(ToolCall(name=tool, args=args), session=session)

    def resolve_approval(
        self, tool: str, args: dict[str, Any], approved: bool, session: Session
    ) -> bool:
        return self.shield.engine.resolve_approval(
            ToolCall(name=tool, args=args), approved, session=session
        )

    def record_result(
        self,
        tool: str,
        args: dict[str, Any],
        result: str,
        session: Session,
        *,
        is_untrusted: bool = False,
        is_confidential: bool = False,
    ) -> str:
        """Update session taint via AgentShield and spotlight untrusted content."""
        self.shield.engine.record(ToolCall(name=tool, args=args), result=result, session=session)
        if is_untrusted:
            session.taint.add(Label.UNTRUSTED)
        if is_confidential:
            session.taint.add(Label.CONFIDENTIAL)
        if is_untrusted:
            return delimit(result, source=tool)
        return result

    def verify_audit_chain(self) -> AuditReport | None:
        if self.audit_path is None or not self.audit_path.is_file():
            return None
        return verify_audit(self.audit_path)

    def render_flow_html(self) -> str:
        if self.audit_path is None or not self.audit_path.is_file():
            return "<p>No AgentShield audit log file initialized.</p>"
        return render_html(self.audit_path, policy=self.policy)

    def close(self) -> None:
        self.shield.close()


_DEFAULT_RUNTIME: AgentShieldRuntime | None = None


def get_agentshield_runtime() -> AgentShieldRuntime:
    global _DEFAULT_RUNTIME
    if _DEFAULT_RUNTIME is None:
        _DEFAULT_RUNTIME = AgentShieldRuntime()
    return _DEFAULT_RUNTIME


def set_agentshield_runtime(runtime: AgentShieldRuntime) -> None:
    global _DEFAULT_RUNTIME
    _DEFAULT_RUNTIME = runtime


__all__ = [
    "AGENTSHIELD_VERSION",
    "AegisMultilingualDetector",
    "AgentShieldRuntime",
    "Verdict",
    "build_agentshield_policy",
    "find_secret",
    "get_agentshield_runtime",
    "redact",
    "set_agentshield_runtime",
]
