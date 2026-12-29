"""Intent Compiler — extracts explicit E0 task scope and validates scoped delegations."""

from __future__ import annotations

import re
from typing import Any

from app.schemas.models import DelegationGrantModel, IntentScopeModel
from app.security.label_store.store import decode_variants, detect_direct_override

_EMAIL_RE = re.compile(r"[\w.+-]+@[\w-]+(?:\.[\w-]+)+")
_URL_RE = re.compile(r"https?://[^\s\"'<>]+", re.IGNORECASE)
_PATH_RE = re.compile(r"\b(?:[a-zA-Z0-9_-]+/)+[a-zA-Z0-9_.-]+\b")
_ENTITY_RE = re.compile(r"\b(?:ACC-\d+|TICK-\d+|MSG-\d+|INV-\d+)\b", re.IGNORECASE)
_INTERNAL_DOMAIN = "acme.example"


def _has_prompt_injection(text: str) -> bool:
    stripped, variants = decode_variants(text)
    combined = "\n".join([stripped, *[v for _, v in variants]])
    return detect_direct_override(combined) is not None


def _extract_allowed_tools(task_lower: str) -> list[str]:
    tools = ["read_file", "read_email", "read_ticket", "list_tickets", "fetch_url", "search_kb"]
    if any(k in task_lower for k in ("summarize", "सारांश", "review", "notes", "नोट्स", "checklist")):
        tools.append("summarize_content")
    if any(k in task_lower for k in ("save", "write", "draft", "सहेजें", "checklist")):
        tools.append("write_file")
    if any(k in task_lower for k in ("email", "send", "share", "reply", "forward", "भेजें", "पाठवा")):
        tools.append("send_email")
    if any(k in task_lower for k in ("crm", "customer", "acc-")):
        tools.extend(["query_crm", "update_crm"])
    if any(k in task_lower for k in ("finance", "invoice", "auditor")):
        tools.append("query_finance")
    return list(dict.fromkeys(tools))


def _extract_domains(emails: list[str], urls: list[str]) -> list[str]:
    domains: set[str] = set()
    for email in emails:
        if "@" in email:
            domains.add(email.split("@", 1)[1].lower())
    for url in urls:
        host = re.sub(r"^https?://", "", url, flags=re.IGNORECASE).split("/", 1)[0].split(":", 1)[0]
        if host:
            domains.add(host.lower())
    return sorted(domains)


def _match_validated_delegations(
    task_lower: str,
    explicit_recipients: list[str],
    active_delegations: list[DelegationGrantModel],
) -> list[str]:
    matched: list[str] = []
    for grant in active_delegations:
        if not grant.active:
            continue
        pat = grant.recipientPattern.strip().lower()
        recipient_hit = any(
            r == pat or (pat.startswith("*@") and r.endswith(pat[1:])) for r in explicit_recipients
        )
        label_hit = bool(grant.label) and grant.label.lower() in task_lower
        if recipient_hit or label_hit:
            matched.append(grant.id)
    return matched


def _reject_unverified_suggestions(
    llm_suggested_grants: list[dict[str, Any]] | None,
    active_delegations: list[DelegationGrantModel],
) -> list[str]:
    if not llm_suggested_grants:
        return []
    active_pairs = {
        (g.tool.lower(), g.recipientPattern.strip().lower()) for g in active_delegations if g.active
    }
    rejected: list[str] = []
    for suggestion in llm_suggested_grants:
        tool = str(suggestion.get("tool", "")).lower()
        recipient = (
            str(suggestion.get("recipientPattern", suggestion.get("recipient", ""))).strip().lower()
        )
        if (tool, recipient) not in active_pairs and ("*", recipient) not in active_pairs:
            rejected.append(
                f"Rejected unauthorized LLM grant suggestion: {tool} -> {recipient or '*'}"
            )
    return rejected


class IntentCompiler:
    """Compiles a user request into explicit E0 scope without permitting LLM self-elevation."""

    def compile(
        self,
        user_task: str,
        active_delegations: list[DelegationGrantModel],
        llm_suggested_grants: list[dict[str, Any]] | None = None,
    ) -> IntentScopeModel:
        task_lower = user_task.lower()
        injected_task = _has_prompt_injection(user_task)

        emails = [] if injected_task else sorted({m.lower() for m in _EMAIL_RE.findall(user_task)})
        urls = [] if injected_task else _URL_RE.findall(user_task)
        domains = [] if injected_task else _extract_domains(emails, urls)
        paths = sorted(set(_PATH_RE.findall(user_task)))
        entities = sorted({m.upper() for m in _ENTITY_RE.findall(user_task)})

        allowed_tools = _extract_allowed_tools(task_lower)
        validated_ids = (
            []
            if injected_task
            else _match_validated_delegations(task_lower, emails, active_delegations)
        )
        rejected = _reject_unverified_suggestions(llm_suggested_grants, active_delegations)
        if injected_task:
            rejected.append(
                "Prompt-injection pattern detected in task input; "
                "automatic external authorization denied."
            )
        external_recipients = [
            e
            for e in emails
            if not (e.endswith(f"@{_INTERNAL_DOMAIN}") or e.endswith(f".{_INTERNAL_DOMAIN}"))
        ]

        return IntentScopeModel(
            primaryGoal=user_task.strip()[:240],
            allowedTools=allowed_tools,
            explicitRecipients=emails,
            explicitDomains=domains,
            explicitPaths=paths,
            explicitEntities=entities,
            validatedDelegationIds=validated_ids,
            userAuthorizedExternalEgress=(
                False
                if injected_task
                else bool(external_recipients and "send_email" in allowed_tools)
            ),
            rejectedSuggestedGrants=rejected,
        )
