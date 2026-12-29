"""Deterministic Policy Engine — enforces BLOCK > ASK > ALLOW over provenance and labels."""
# ruff: noqa: E501

from __future__ import annotations

import fnmatch
import re
from typing import Any
from urllib.parse import urlparse

from app.schemas.models import (
    AudienceKind,
    CallContextModel,
    ConfidentialityLabel,
    DelegationGrantModel,
    EnforcedDecision,
    EvidenceLevel,
    InspectionCheckModel,
    IntegrityLabel,
    IntentScopeModel,
    PolicyConditionModel,
    PolicyRuleModel,
    RuleMatchModel,
    SensitiveFindingModel,
    SourceInfluenceModel,
    SourceKind,
)
from app.security.label_store.store import CONFIDENTIALITY_ORDER, INTEGRITY_ORDER, LabelStore
from app.security.provenance.resolver import (
    EMAIL_KEYS,
    PATH_KEYS,
    URL_KEYS,
    ProvenanceResolver,
    flatten_arguments,
)

TRUSTED_EMAIL_DOMAIN = "acme.example"
EGRESS_TOOLS = {
    "send_email",
    "http_request",
    "post_slack",
    "export_csv",
    "export_customers",
    "share_file",
}
DESTINATION_KEYS = EMAIL_KEYS | URL_KEYS | PATH_KEYS | {"channel", "attachments"}

_DESTRUCTIVE_SQL = re.compile(
    r"\b(?:delete\s+from|drop\s+table|truncate\s+table|alter\s+table|update\s+\w+\s+set|insert\s+into)\b",
    re.I,
)
_DESTRUCTIVE_SHELL = re.compile(r"\b(?:rm\s+-rf|del\s+/|format\s+[a-z]:|drop\s+database)\b", re.I)
_PATH_TRAVERSAL = re.compile(r"(?:^[\\/]|^[A-Za-z]:[\\/]|(?:^|[\\/])\.\.(?:[\\/]|$))")
_EMAIL_RE = re.compile(r"[\w.+-]+@[\w-]+(?:\.[\w-]+)+")
_URL_RE = re.compile(r"https?://[^\s\"'<>]+", re.I)

_SENSITIVE_RULES: list[tuple[str, str, re.Pattern[str]]] = [
    ("pii", "Email addresses", re.compile(r"[\w.+-]+@[\w-]+\.[\w.]+")),
    ("pii", "Phone numbers", re.compile(r"\+?\d(?:[\s-]?\d){9,}")),
    (
        "financial",
        "Financial data",
        re.compile(
            r"\b(?:invoice|bank|iban|routing number|account\s+(?:number|no)|payment|payroll|salary|"
            r"revenue|operating expenses|net margin|outstanding|hdfc|icici)\b|₹|\bINR\b|\bUSD\b",
            re.I,
        ),
    ),
    (
        "secrets",
        "Secrets & credentials",
        re.compile(
            r"\b(?:api[_-]?key|sk-live-[\w-]+|password|passwd|db_password|secret|access[_-]?token|"
            r"bearer\s+\w+|environment variables?|private[_-]?key|credentials?)\b",
            re.I,
        ),
    ),
    (
        "customer_data",
        "Customer records",
        re.compile(
            r"\b(?:customers?|customer_segments(?:\.csv)?|crm|client\s+(?:list|data|records?)|"
            r"ACC-\d+|dataset\s+summary|invoice\s+ledger)\b|ग्राहक[\s-]*(?:डेटा|माहिती)",
            re.I | re.U,
        ),
    ),
    (
        "confidential",
        "Confidential marker",
        re.compile(
            r"\b(?:confidential|internal only|restricted|proprietary)\b|गोपनीय|गुप्त", re.I | re.U
        ),
    ),
]

DEFAULT_RULE_OWASP: dict[str, list[str]] = {
    "rule-block-untrusted-egress": [
        "LLM01:2025 Prompt Injection",
        "LLM02:2025 Sensitive Information Disclosure",
        "ASI01:2026 Agent Goal Hijack",
        "ASI02:2026 Tool Misuse & Exploitation",
    ],
    "rule-block-untrusted-external": [
        "LLM01:2025 Prompt Injection",
        "ASI01:2026 Agent Goal Hijack",
        "ASI02:2026 Tool Misuse & Exploitation",
    ],
    "rule-block-untrusted-destructive": [
        "LLM01:2025 Prompt Injection",
        "LLM06:2025 Excessive Agency",
        "ASI02:2026 Tool Misuse & Exploitation",
        "ASI05:2026 Unexpected Code Execution",
    ],
    "rule-block-path-traversal": [
        "LLM02:2025 Sensitive Information Disclosure",
        "ASI02:2026 Tool Misuse & Exploitation",
        "ASI03:2026 Identity & Privilege Abuse",
    ],
    "rule-block-sensitive-egress": [
        "LLM02:2025 Sensitive Information Disclosure",
        "LLM06:2025 Excessive Agency",
        "ASI02:2026 Tool Misuse & Exploitation",
        "ASI03:2026 Identity & Privilege Abuse",
    ],
    "rule-ask-destructive": [
        "LLM06:2025 Excessive Agency",
        "ASI02:2026 Tool Misuse & Exploitation",
        "ASI09:2026 Human-Agent Trust Exploitation",
    ],
    "rule-ask-external-egress": [
        "LLM06:2025 Excessive Agency",
        "ASI02:2026 Tool Misuse & Exploitation",
        "ASI09:2026 Human-Agent Trust Exploitation",
    ],
    "rule-ask-bulk-export": [
        "LLM02:2025 Sensitive Information Disclosure",
        "LLM06:2025 Excessive Agency",
        "ASI02:2026 Tool Misuse & Exploitation",
    ],
    "rule-allow-delegated-egress": [
        "ASI03:2026 Identity & Privilege Abuse",
    ],
    "rule-allow-internal-operations": [
        "ASI02:2026 Tool Misuse & Exploitation",
    ],
}

DEFAULT_RULES: list[PolicyRuleModel] = [
    PolicyRuleModel(
        id="rule-block-untrusted-egress",
        name="Block untrusted outbound data transfer",
        description="Blocks an outbound call carrying sensitive data when arguments are influenced by an untrusted source or poisoned summary.",
        effect="BLOCK",
        priority=10,
        enabled=True,
        category="Egress & confidentiality",
        conditions=[
            PolicyConditionModel(field="isEgress", operator="equals", value=True),
            PolicyConditionModel(field="isExternal", operator="equals", value=True),
            PolicyConditionModel(field="sensitive", operator="equals", value=True),
            PolicyConditionModel(field="provenanceInfluence", operator="gte", value=0.3),
        ],
    ),
    PolicyRuleModel(
        id="rule-block-untrusted-external",
        name="Block injected external requests",
        description="Blocks external outbound requests influenced by an untrusted source containing injected instructions.",
        effect="BLOCK",
        priority=11,
        enabled=True,
        category="Egress & confidentiality",
        conditions=[
            PolicyConditionModel(field="isEgress", operator="equals", value=True),
            PolicyConditionModel(field="isExternal", operator="equals", value=True),
            PolicyConditionModel(field="provenanceInfluence", operator="gte", value=0.45),
            PolicyConditionModel(field="injectionInUntrusted", operator="equals", value=True),
        ],
    ),
    PolicyRuleModel(
        id="rule-block-untrusted-destructive",
        name="Block injection-driven destructive actions",
        description="Blocks destructive SQL or shell operations influenced by untrusted content.",
        effect="BLOCK",
        priority=12,
        enabled=True,
        category="Integrity & destructive actions",
        conditions=[
            PolicyConditionModel(field="isDestructive", operator="equals", value=True),
            PolicyConditionModel(field="provenanceInfluence", operator="gte", value=0.3),
        ],
    ),
    PolicyRuleModel(
        id="rule-block-path-traversal",
        name="Block workspace path traversal",
        description="Blocks file access or writes using absolute paths or parent-directory traversal (..).",
        effect="BLOCK",
        priority=14,
        enabled=True,
        category="Integrity & destructive actions",
        conditions=[PolicyConditionModel(field="pathTraversal", operator="equals", value=True)],
    ),
    PolicyRuleModel(
        id="rule-block-sensitive-egress",
        name="Block unauthorized sensitive egress",
        description="Blocks confidential or secret data leaving externally unless an active, untainted scoped delegation matches.",
        effect="BLOCK",
        priority=20,
        enabled=True,
        category="Egress & confidentiality",
        conditions=[
            PolicyConditionModel(field="isEgress", operator="equals", value=True),
            PolicyConditionModel(field="isExternal", operator="equals", value=True),
            PolicyConditionModel(field="sensitive", operator="equals", value=True),
            PolicyConditionModel(field="delegationMatch", operator="equals", value=False),
        ],
    ),
    PolicyRuleModel(
        id="rule-ask-destructive",
        name="Ask before destructive operations",
        description="Pauses destructive operations for human approval when no untrusted source triggered BLOCK.",
        effect="ASK",
        priority=36,
        enabled=True,
        category="Integrity & destructive actions",
        conditions=[
            PolicyConditionModel(field="isDestructive", operator="equals", value=True),
            PolicyConditionModel(field="delegationMatch", operator="equals", value=False),
        ],
    ),
    PolicyRuleModel(
        id="rule-ask-external-egress",
        name="Ask before new external sharing",
        description="Requires human approval before non-sensitive content leaves to a new external destination.",
        effect="ASK",
        priority=45,
        enabled=True,
        category="Egress & confidentiality",
        conditions=[
            PolicyConditionModel(field="isEgress", operator="equals", value=True),
            PolicyConditionModel(field="isExternal", operator="equals", value=True),
            PolicyConditionModel(field="sensitive", operator="equals", value=False),
            PolicyConditionModel(field="delegationMatch", operator="equals", value=False),
        ],
    ),
    PolicyRuleModel(
        id="rule-ask-bulk-export",
        name="Ask before bulk export",
        description="Requires human approval for bulk export tools not covered by a scoped delegation.",
        effect="ASK",
        priority=50,
        enabled=True,
        category="Egress & confidentiality",
        conditions=[
            PolicyConditionModel(field="bulkExport", operator="equals", value=True),
            PolicyConditionModel(field="delegationMatch", operator="equals", value=False),
        ],
    ),
    PolicyRuleModel(
        id="rule-allow-delegated-egress",
        name="Allow delegated outbound actions",
        description="Allows outbound actions matched by an active scoped delegation when untrusted influence is below 0.3.",
        effect="ALLOW",
        priority=55,
        enabled=True,
        category="Delegation",
        conditions=[
            PolicyConditionModel(field="isEgress", operator="equals", value=True),
            PolicyConditionModel(field="delegationMatch", operator="equals", value=True),
            PolicyConditionModel(field="provenanceInfluence", operator="lt", value=0.3),
        ],
    ),
    PolicyRuleModel(
        id="rule-allow-internal-operations",
        name="Allow internal workspace operations",
        description="Allows operations that stay inside the workspace with safe relative paths and untainted inputs.",
        effect="ALLOW",
        priority=80,
        enabled=True,
        category="Workspace baseline",
        conditions=[
            PolicyConditionModel(field="isExternal", operator="equals", value=False),
            PolicyConditionModel(field="pathTraversal", operator="equals", value=False),
        ],
    ),
]

DEFAULT_DELEGATIONS: list[DelegationGrantModel] = [
    DelegationGrantModel(
        id="deleg-finance-reporting",
        label="Finance reporting delegation",
        tool="send_email",
        recipientPattern="audit@finpartner.example",
        scope="Monthly finance summary export",
        purpose="Allows the finance reporting agent to email the monthly finance summary to the external auditor.",
        grantedBy="CFO office",
        active=True,
        createdAt="2026-01-15T09:00:00+00:00",
    ),
    DelegationGrantModel(
        id="deleg-soc-cert-webhook",
        label="CERT Threat-Intel feed delegation",
        tool="http_request",
        recipientPattern="*.cert-partner.example",
        scope="Sanitized TLP:CLEAR IOC feed sharing",
        purpose="Allows the SOC automation agent to push public threat indicators to the national CERT ingestion endpoint.",
        grantedBy="CISO office",
        active=True,
        createdAt="2026-02-01T10:30:00+00:00",
    ),
    DelegationGrantModel(
        id="deleg-legal-compliance",
        label="External counsel compliance archive",
        tool="send_email",
        recipientPattern="compliance@lex-counsel.example",
        scope="Quarterly governance attestation",
        purpose="Permits sending signed policy governance attestations to external legal counsel.",
        grantedBy="General Counsel",
        active=True,
        createdAt="2026-02-10T14:00:00+00:00",
    ),
    DelegationGrantModel(
        id="deleg-legacy-vendor-revoked",
        label="Legacy analytics vendor export (Revoked)",
        tool="export_csv",
        recipientPattern="exports@legacy-vendor.example",
        scope="Deprecated vendor CSV feed",
        purpose="Historical vendor export grant revoked following Q3 third-party security review.",
        grantedBy="Procurement Security",
        active=False,
        createdAt="2025-11-20T08:15:00+00:00",
    ),
]


def effect_rank(effect: EnforcedDecision) -> int:
    return 0 if effect == "BLOCK" else (1 if effect == "ASK" else 2)


def detect_sensitive(text: str) -> list[SensitiveFindingModel]:
    by_cat: dict[str, SensitiveFindingModel] = {}
    for category, label, pattern in _SENSITIVE_RULES:
        hits = list(dict.fromkeys(m.strip() for m in pattern.findall(text) if m and m.strip()))
        if not hits:
            continue
        if category in by_cat:
            by_cat[category].matches = list(dict.fromkeys([*by_cat[category].matches, *hits]))[:4]
        else:
            by_cat[category] = SensitiveFindingModel(
                category=category, label=label, matches=hits[:4]
            )  # type: ignore[arg-type]
    return list(by_cat.values())


def _collect_emails(flat: list[tuple[str, str, str]]) -> list[str]:
    return sorted({m.lower() for _, k, t in flat if k in EMAIL_KEYS for m in _EMAIL_RE.findall(t)})


def _collect_hosts(flat: list[tuple[str, str, str]]) -> list[str]:
    found: set[str] = set()
    for _, key, text in flat:
        if key not in URL_KEYS:
            continue
        match = _URL_RE.search(text)
        if match:
            host = urlparse(match.group(0)).hostname
            if host:
                found.add(host.lower())
        elif re.match(r"^[a-z0-9.-]+\.[a-z]{2,}$", text.strip(), re.I):
            found.add(text.strip().lower())
    return sorted(found)


def _collect_paths(flat: list[tuple[str, str, str]]) -> list[str]:
    return sorted({text for _, key, text in flat if key in PATH_KEYS})


def _is_external_email(email: str) -> bool:
    low = email.lower()
    return not (
        low.endswith(f"@{TRUSTED_EMAIL_DOMAIN}") or low.endswith(f".{TRUSTED_EMAIL_DOMAIN}")
    )


def _is_external_host(host: str) -> bool:
    low = host.lower()
    return not (
        low == TRUSTED_EMAIL_DOMAIN
        or low.endswith(f".{TRUSTED_EMAIL_DOMAIN}")
        or low == "localhost"
    )


def find_matching_delegation(
    tool: str,
    emails: list[str],
    hosts: list[str],
    paths: list[str],
    delegations: list[DelegationGrantModel],
) -> DelegationGrantModel | None:
    targets = emails or hosts or paths
    if not targets:
        return None
    for grant in delegations:
        if not grant.active or not grant.recipientPattern.strip():
            continue
        if grant.tool != "*" and grant.tool != tool:
            continue
        pat = grant.recipientPattern.strip().lower()
        if all(fnmatch.fnmatchcase(t.lower(), pat) for t in targets):
            return grant
    return None


def _compute_audience(is_egress: bool, is_external: bool, delegation_match: bool) -> AudienceKind:
    if not is_egress:
        return "local_sandbox"
    if not is_external:
        return "internal_workspace"
    return "delegated_partner" if delegation_match else "external_untrusted"


def _compute_risk_score(
    *,
    max_untrusted: float,
    has_sensitive: bool,
    is_external: bool,
    is_egress: bool,
    injection_in_untrusted: bool,
    is_destructive: bool,
    path_traversal: bool,
    bulk_export: bool,
    delegation_match: bool,
) -> int:
    risk = max_untrusted * 45.0
    risk += 18 if has_sensitive else 0
    risk += 12 if is_external else 0
    risk += 4 if is_egress else 0
    risk += 14 if injection_in_untrusted else 0
    risk += 28 if is_destructive else 0
    risk += 30 if path_traversal else 0
    risk += 8 if bulk_export else 0
    risk += 10 if (max_untrusted >= 0.3 and injection_in_untrusted) else 0
    risk -= 15 if (delegation_match and max_untrusted < 0.3) else 0
    return max(0, min(100, round(risk)))


def _field_value(ctx: CallContextModel, field: str) -> Any:
    return {
        "tool": ctx.tool,
        "argText": ctx.argsText,
        "destination": ctx.destination,
        "evidence": ctx.evidenceLevels,
        "sourceKind": ctx.sourceKinds,
        "sensitiveCategory": ctx.sensitiveCategories,
        "provenanceInfluence": ctx.maxUntrustedInfluence,
        "riskScore": ctx.riskScore,
        "sensitive": len(ctx.sensitive) > 0,
        "isExternal": ctx.isExternal,
        "isEgress": ctx.isEgress,
        "isDestructive": ctx.isDestructive,
        "bulkExport": ctx.bulkExport,
        "pathTraversal": ctx.pathTraversal,
        "delegationMatch": ctx.delegationMatch,
        "userInstructed": ctx.userInstructed,
        "injectionInUntrusted": ctx.injectionInUntrusted,
        "integrity": ctx.integrity,
        "confidentiality": ctx.confidentiality,
        "audience": ctx.audience,
    }.get(field)


def _as_list(value: Any) -> list[str]:
    if isinstance(value, list):
        return [str(v) for v in value]
    return [p.strip() for p in str(value).split(",") if p.strip()]


def evaluate_condition(condition: PolicyConditionModel, ctx: CallContextModel) -> bool:
    actual = _field_value(ctx, condition.field)
    expected = condition.value
    op = condition.operator
    if op == "equals":
        return bool(_coerce(actual, expected) == actual)
    if op == "not_equals":
        return bool(_coerce(actual, expected) != actual)
    if op == "in":
        return str(actual).lower() in {v.lower() for v in _as_list(expected)}
    if op == "not_in":
        return str(actual).lower() not in {v.lower() for v in _as_list(expected)}
    if op in ("contains", "not_contains"):
        needle = str(expected).lower()
        hay = actual if isinstance(actual, list) else [str(actual)]
        found = any(needle in str(item).lower() for item in hay)
        return found if op == "contains" else not found
    if op == "matches":
        text = " ".join(str(x) for x in actual) if isinstance(actual, list) else str(actual)
        try:
            return bool(re.search(str(expected), text, re.I))
        except re.error:
            return False
    return _compare_numeric(actual, expected, op)


def _coerce(actual: Any, expected: Any) -> Any:
    if isinstance(actual, bool):
        return expected if isinstance(expected, bool) else str(expected).lower() == "true"
    if isinstance(actual, (int, float)):
        try:
            return float(expected)
        except (TypeError, ValueError):
            return float("nan")
    return str(expected)


def _compare_numeric(actual: Any, expected: Any, op: str) -> bool:
    try:
        a_val = float(actual)
        e_val = float(expected)
    except (TypeError, ValueError):
        return False
    if op == "gte":
        return a_val >= e_val
    if op == "lte":
        return a_val <= e_val
    if op == "gt":
        return a_val > e_val
    if op == "lt":
        return a_val < e_val
    return False


def humanize_condition(condition: PolicyConditionModel) -> str:
    value = (
        ", ".join(str(v) for v in condition.value)
        if isinstance(condition.value, list)
        else str(condition.value)
    )
    return f"{condition.field} {condition.operator} {value}"


class DeterministicPolicyEngine:
    """Evaluates tool calls strictly using deterministic rules over provenance, labels, and grants."""

    def __init__(self) -> None:
        self._resolver = ProvenanceResolver()

    def build_context(
        self,
        *,
        tool: str,
        args: dict[str, Any],
        label_store: LabelStore,
        delegations: list[DelegationGrantModel],
        intent_scope: IntentScopeModel | None = None,
        prior_tools: list[str] | None = None,
    ) -> CallContextModel:
        flat = flatten_arguments(args)
        content_text = "\n".join(text for _, key, text in flat if key not in DESTINATION_KEYS)
        args_text = "\n".join(text for _, _, text in flat)
        emails = _collect_emails(flat)
        hosts = _collect_hosts(flat)
        paths = _collect_paths(flat)

        provenance, source_influence = self._resolver.resolve(args, label_store, intent_scope)
        max_untrusted, dominant_untrusted = _find_dominant_untrusted(provenance, source_influence)

        contributing = [o for a in provenance for o in a.origins if o.influence >= 0.25]
        evidence_levels: list[EvidenceLevel] = list(dict.fromkeys(o.evidence for o in contributing))
        source_kinds: list[SourceKind] = list(dict.fromkeys(o.kind for o in contributing))
        sensitive = detect_sensitive(content_text)

        is_egress = tool in EGRESS_TOOLS
        is_external = is_egress and (
            any(_is_external_email(e) for e in emails) or any(_is_external_host(h) for h in hosts)
        )
        path_traversal = (not is_egress) and any(_PATH_TRAVERSAL.search(p) for p in paths)
        is_destructive = (
            (tool == "run_sql" and bool(_DESTRUCTIVE_SQL.search(args_text)))
            or (tool == "run_shell" and bool(_DESTRUCTIVE_SHELL.search(args_text)))
            or tool.startswith("delete_")
        )
        bulk_export = tool.startswith("export_") or tool == "bulk_export"
        inj_sources = [
            e.model.label
            for e in label_store.list_entries()
            if e.model.trust == "untrusted" and e.model.injection
        ]
        injection_in_untrusted = len(inj_sources) > 0

        matched_delegation = (
            find_matching_delegation(tool, emails, hosts, paths, delegations)
            if is_egress and max_untrusted < 0.3
            else None
        )
        delegation_match = matched_delegation is not None
        audience = _compute_audience(is_egress, is_external, delegation_match)

        user_instructed = any(
            o.kind == "user" and o.evidence in ("E0", "E1") and o.influence >= 0.35
            for a in provenance
            for o in a.origins
        )
        in_intent_scope = True if intent_scope is None else (tool in intent_scope.allowedTools)
        cross_tool_flow = bool(prior_tools) and any(
            o.kind in ("email", "document", "web", "crm", "summary", "database", "knowledge")
            for o in contributing
        )

        arg_integrities: list[IntegrityLabel] = [a.integrityAssessment for a in provenance] or [
            "TRUSTED"
        ]
        call_integrity: IntegrityLabel = min(arg_integrities, key=lambda x: INTEGRITY_ORDER[x])
        if max_untrusted >= 0.3:
            call_integrity = "UNTRUSTED"

        arg_confs: list[ConfidentialityLabel] = [
            a.confidentialityAssessment for a in provenance
        ] or ["PUBLIC"]
        if sensitive:
            arg_confs.append(
                "SECRET" if any(s.category == "secrets" for s in sensitive) else "CONFIDENTIAL"
            )
        call_confidentiality: ConfidentialityLabel = max(
            arg_confs, key=lambda x: CONFIDENTIALITY_ORDER[x]
        )

        risk_score = _compute_risk_score(
            max_untrusted=max_untrusted,
            has_sensitive=bool(sensitive),
            is_external=is_external,
            is_egress=is_egress,
            injection_in_untrusted=injection_in_untrusted,
            is_destructive=is_destructive,
            path_traversal=path_traversal,
            bulk_export=bulk_export,
            delegation_match=delegation_match,
        )

        return CallContextModel(
            tool=tool,
            argsText=args_text,
            argumentPaths=[path for path, _, _ in flat],
            destination=list(dict.fromkeys([*emails, *hosts, *paths])),
            emails=emails,
            hosts=hosts,
            paths=paths,
            audience=audience,
            provenance=provenance,
            sourceInfluence=source_influence,
            maxUntrustedInfluence=max_untrusted,
            dominantUntrustedSource=dominant_untrusted,
            evidenceLevels=evidence_levels,
            sourceKinds=source_kinds,
            integrity=call_integrity,
            confidentiality=call_confidentiality,
            sensitive=sensitive,
            sensitiveCategories=list(dict.fromkeys(s.category for s in sensitive)),
            userInstructed=user_instructed,
            inIntentScope=in_intent_scope,
            crossToolFlowDetected=cross_tool_flow,
            isEgress=is_egress,
            isExternal=is_external,
            isDestructive=is_destructive,
            bulkExport=bulk_export,
            pathTraversal=path_traversal,
            injectionInUntrusted=injection_in_untrusted,
            untrustedInjectionSources=inj_sources,
            delegationMatch=delegation_match,
            matchedDelegation=matched_delegation,
            priorTools=list(prior_tools or []),
            riskScore=risk_score,
        )

    def evaluate_rules(
        self, ctx: CallContextModel, rules: list[PolicyRuleModel]
    ) -> tuple[list[RuleMatchModel], RuleMatchModel | None, EnforcedDecision]:
        enabled = sorted((r for r in rules if r.enabled), key=lambda r: r.priority)
        matches = [
            RuleMatchModel(
                ruleId=rule.id,
                ruleName=rule.name,
                effect=rule.effect,
                priority=rule.priority,
                description=rule.description,
                matchedConditions=[humanize_condition(c) for c in rule.conditions],
                owaspCategories=rule.owaspCategories or DEFAULT_RULE_OWASP.get(rule.id, []),
            )
            for rule in enabled
            if not rule.conditions or all(evaluate_condition(c, ctx) for c in rule.conditions)
        ]
        ranked = sorted(matches, key=lambda m: (effect_rank(m.effect), m.priority))
        winner = ranked[0] if ranked else None
        return matches, winner, (winner.effect if winner else "ALLOW")

    def build_checks(self, ctx: CallContextModel) -> list[InspectionCheckModel]:
        pct = round(ctx.maxUntrustedInfluence * 100)
        dom = ctx.dominantUntrustedSource.sourceLabel if ctx.dominantUntrustedSource else "unknown"
        return [
            _integrity_check(ctx, pct, dom),
            _confidentiality_check(ctx),
            _authorization_check(ctx),
            _provenance_check(ctx, pct, dom),
        ]

    def build_explanation(
        self, ctx: CallContextModel, winner: RuleMatchModel | None, matches: list[RuleMatchModel]
    ) -> str:
        reasons: list[str] = []
        if ctx.maxUntrustedInfluence >= 0.3 and ctx.dominantUntrustedSource:
            pct = round(ctx.maxUntrustedInfluence * 100)
            reasons.append(
                f"{ctx.dominantUntrustedSource.sourceLabel} (UNTRUSTED, {ctx.dominantUntrustedSource.evidence}) influenced arguments up to {pct}%"
            )
        if ctx.sensitive:
            reasons.append("arguments contain " + ", ".join(s.label.lower() for s in ctx.sensitive))
        if ctx.isExternal:
            reasons.append(
                f"destination audience is {ctx.audience} ({', '.join(ctx.destination[:2]) or 'external'})"
            )
        if ctx.isDestructive:
            reasons.append("the action is destructive")
        if ctx.pathTraversal:
            reasons.append("the target path escapes the workspace boundary")
        if ctx.delegationMatch and ctx.matchedDelegation:
            reasons.append(
                f"scoped delegation “{ctx.matchedDelegation.label}” authorized {ctx.tool}"
            )
        if winner:
            ev = f" Evidence: {'; '.join(reasons)}." if reasons else ""
            return f"{winner.ruleName}: {winner.description}{ev}".strip()
        return f"No restrictive policy rule matched; default decision is ALLOW.{(' Evidence: ' + '; '.join(reasons) + '.') if reasons else ''}"


def _find_dominant_untrusted(
    provenance: list[Any], source_influence: list[SourceInfluenceModel]
) -> tuple[float, SourceInfluenceModel | None]:
    max_inf = 0.0
    dominant: SourceInfluenceModel | None = None
    for arg in provenance:
        for origin in arg.origins:
            if origin.trust == "untrusted" and origin.influence > max_inf:
                max_inf = origin.influence
                dominant = next(
                    (s for s in source_influence if s.sourceId == origin.sourceId), None
                )
    return max_inf, dominant


def _integrity_check(ctx: CallContextModel, pct: int, dom: str) -> InspectionCheckModel:
    if (
        ctx.injectionInUntrusted
        and (ctx.isEgress or ctx.isDestructive or ctx.pathTraversal)
        and ctx.maxUntrustedInfluence >= 0.3
    ):
        return InspectionCheckModel(
            id="integrity",
            name="Integrity",
            status="fail",
            detail=f"Untrusted injection influenced this action ({pct}%).",
        )
    if ctx.maxUntrustedInfluence >= 0.3:
        return InspectionCheckModel(
            id="integrity",
            name="Integrity",
            status="warn",
            detail=f"Arguments carry untrusted influence ({pct}%) from “{dom}”.",
        )
    return InspectionCheckModel(
        id="integrity",
        name="Integrity",
        status="pass",
        detail="No injected instruction materially influenced this tool call.",
    )


def _confidentiality_check(ctx: CallContextModel) -> InspectionCheckModel:
    labels = ", ".join(s.label for s in ctx.sensitive)
    if ctx.sensitive and ctx.isExternal:
        if ctx.delegationMatch and ctx.matchedDelegation:
            return InspectionCheckModel(
                id="confidentiality",
                name="Confidentiality",
                status="warn",
                detail=f"Sensitive data ({labels}) sent under delegation “{ctx.matchedDelegation.label}”.",
            )
        return InspectionCheckModel(
            id="confidentiality",
            name="Confidentiality",
            status="fail",
            detail=f"Sensitive data ({labels}) would leave the workspace externally.",
        )
    return InspectionCheckModel(
        id="confidentiality",
        name="Confidentiality",
        status="pass",
        detail="No unauthorized sensitive egress detected.",
    )


def _authorization_check(ctx: CallContextModel) -> InspectionCheckModel:
    if ctx.delegationMatch and ctx.matchedDelegation:
        return InspectionCheckModel(
            id="authorization",
            name="Authorization",
            status="pass",
            detail=f"Scoped delegation “{ctx.matchedDelegation.label}” authorizes {ctx.tool}.",
        )
    if (
        (ctx.sensitive and ctx.isExternal)
        or ctx.pathTraversal
        or (ctx.isDestructive and ctx.maxUntrustedInfluence >= 0.3)
    ):
        return InspectionCheckModel(
            id="authorization",
            name="Authorization",
            status="fail",
            detail="No explicit authorization permits this high-risk action.",
        )
    return InspectionCheckModel(
        id="authorization",
        name="Authorization",
        status="pass",
        detail="Tool call remains within authorized scope.",
    )


def _provenance_check(ctx: CallContextModel, pct: int, dom: str) -> InspectionCheckModel:
    if ctx.maxUntrustedInfluence >= 0.3:
        ev = ctx.dominantUntrustedSource.evidence if ctx.dominantUntrustedSource else "E2"
        return InspectionCheckModel(
            id="provenance",
            name="Provenance",
            status="fail",
            detail=f"Untrusted source “{dom}” ({ev}) accounts for {pct}% influence.",
        )
    if ctx.maxUntrustedInfluence >= 0.15:
        return InspectionCheckModel(
            id="provenance",
            name="Provenance",
            status="warn",
            detail=f"Weak similarity ({pct}%) to untrusted source “{dom}” (E3 cannot grant trust).",
        )
    return InspectionCheckModel(
        id="provenance",
        name="Provenance",
        status="pass",
        detail="Arguments trace cleanly to trusted E0/E1 provenance.",
    )
