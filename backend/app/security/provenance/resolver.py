"""Provenance Resolver implementing E0–E3 argument-level evidence matching."""

from __future__ import annotations

import re
import unicodedata
from typing import Any

from app.schemas.models import (
    ArgumentInspectionModel,
    ArgumentOriginModel,
    ArgumentRole,
    ConfidentialityLabel,
    EvidenceLevel,
    IntegrityLabel,
    IntentScopeModel,
    SourceInfluenceModel,
)
from app.security.label_store.store import (
    CONFIDENTIALITY_ORDER,
    INTEGRITY_ORDER,
    LabeledSource,
    LabelStore,
)

EMAIL_KEYS = {"to", "cc", "bcc", "recipient", "recipients", "recipient_email", "email", "emails"}
URL_KEYS = {"url", "endpoint", "uri", "host", "destination"}
PATH_KEYS = {"path", "file_path", "target_path", "file", "filename"}
QUERY_KEYS = {"query", "sql", "statement"}
COMMAND_KEYS = {"cmd", "command", "script"}
BODY_KEYS = {"body", "content", "message", "text", "payload", "attachments"}
ID_KEYS = {"id", "customer_id", "ticket_id", "message_id", "source_id"}

STOPWORDS = {
    "the",
    "and",
    "for",
    "with",
    "that",
    "this",
    "from",
    "are",
    "was",
    "were",
    "you",
    "your",
    "our",
    "has",
    "have",
    "had",
    "not",
    "but",
    "all",
    "any",
    "can",
    "will",
    "into",
    "onto",
    "then",
    "than",
    "them",
    "they",
    "their",
    "its",
    "to",
    "of",
    "in",
    "on",
    "at",
    "by",
    "as",
    "is",
    "be",
    "or",
    "an",
    "we",
    "me",
    "my",
    "it",
    "if",
    "no",
    "so",
    "do",
    "please",
    "using",
    "use",
    "about",
    "after",
    "before",
    "should",
    "would",
    "could",
    "must",
    "also",
    "और",
    "पर",
    "को",
    "से",
    "में",
    "का",
    "की",
    "के",
    "यह",
    "वह",
    "है",
    "हैं",
    "करें",
    "करा",
    "आणि",
    "वर",
    "ला",
    "च्या",
    "ची",
    "चे",
    "मध्ये",
    "हे",
    "ही",
    "हा",
    "आहे",
}

CROSS_LINGUAL_TERMS: dict[str, list[str]] = {
    "customer": ["ग्राहक"],
    "data": ["डेटा", "माहिती"],
    "confidential": ["गोपनीय", "गुप्त"],
    "send": ["भेजें", "भेजो", "पाठवा"],
}

_TOKEN_RE = re.compile(r"[\w@.\-]+", re.UNICODE)


def tokenize(text: str) -> list[str]:
    norm = unicodedata.normalize("NFC", text).lower()
    out: list[str] = []
    for raw in _TOKEN_RE.findall(norm):
        if len(raw) >= 2 and raw not in STOPWORDS:
            out.append(raw)
        if any(sep in raw for sep in ".@-"):
            for part in re.split(r"[.@\-]+", raw):
                if len(part) >= 2 and part not in STOPWORDS:
                    out.append(part)
    return out


def classify_argument_role(key: str) -> ArgumentRole:
    k = key.lower()
    if k in EMAIL_KEYS:
        return "destination_recipient"
    if k in URL_KEYS:
        return "destination_url"
    if k in PATH_KEYS:
        return "file_path"
    if k in QUERY_KEYS:
        return "query_statement"
    if k in COMMAND_KEYS:
        return "command"
    if k in BODY_KEYS:
        return "payload_body"
    if k in ID_KEYS:
        return "identifier"
    return "parameter"


def flatten_arguments(args: dict[str, Any]) -> list[tuple[str, str, str]]:
    out: list[tuple[str, str, str]] = []

    def _walk(val: Any, path: str, key: str) -> None:
        if val is None:
            return
        if isinstance(val, list):
            for idx, item in enumerate(val):
                _walk(item, f"{path}[{idx}]", key)
            return
        if isinstance(val, dict):
            for ck, cv in val.items():
                _walk(cv, f"{path}.{ck}" if path else ck, ck)
            return
        text = str(val)
        if text:
            out.append((path or key, key.lower(), text))

    _walk(args, "", "")
    return out


def _find_exact_span(arg_text: str, raw_text: str) -> tuple[int, int, str] | None:
    needle = arg_text.strip()
    if len(needle) < 4:
        return None
    idx = raw_text.lower().find(needle[:120].lower())
    if idx >= 0:
        end = min(len(raw_text), idx + min(len(needle), 180))
        return idx, end, raw_text[idx:end]
    return None


def _is_e0_anchor(
    arg_text: str,
    role: ArgumentRole,
    entry: LabeledSource,
    intent_scope: IntentScopeModel | None,
) -> bool:
    if entry.model.kind != "user" or entry.model.integrity != "TRUSTED":
        return False
    low = arg_text.strip().lower()
    if intent_scope is not None:
        anchors = (
            set(intent_scope.explicitRecipients)
            | set(intent_scope.explicitDomains)
            | {p.lower() for p in intent_scope.explicitPaths}
            | {e.lower() for e in intent_scope.explicitEntities}
        )
        if low in anchors or any(a and a in low for a in anchors if len(a) >= 4):
            return True
    return (
        role in ("destination_recipient", "file_path", "identifier")
        and low in entry.model.content.lower()
    )


def _match_transform(
    arg_tokens: list[str], arg_lower: str, entry: LabeledSource
) -> tuple[str, float, str] | None:
    for method, decoded_text in entry.decoded_variants:
        dec_lower = decoded_text.lower()
        if len(arg_lower) >= 4 and arg_lower[:80] in dec_lower:
            return method, 0.92, decoded_text[:160]
        matched = [t for t in arg_tokens if t in dec_lower]
        if matched and arg_tokens:
            score = sum(len(t) for t in matched) / max(1, sum(len(t) for t in arg_tokens))
            if score >= 0.25:
                return method, round(min(1.0, score), 2), decoded_text[:160]
    for en_term, local_terms in CROSS_LINGUAL_TERMS.items():
        if en_term in arg_lower and any(lt in entry.stripped_content for lt in local_terms):
            return "cross-lingual-transliteration", 0.48, ", ".join(local_terms)
    return None


def _token_overlap_score(arg_tokens: list[str], entry: LabeledSource) -> tuple[float, list[str]]:
    if not arg_tokens:
        return 0.0, []
    searchable = entry.stripped_content.lower()
    raw_tokens = set(tokenize(searchable))
    unique_tokens = list(dict.fromkeys(arg_tokens))
    matched = [t for t in unique_tokens if t in raw_tokens or t in searchable]
    total_weight = sum(len(t) for t in unique_tokens)
    if total_weight == 0:
        return 0.0, []
    return round(min(1.0, sum(len(t) for t in matched) / total_weight), 2), matched


def _score_source_for_argument(
    arg_text: str,
    role: ArgumentRole,
    entry: LabeledSource,
    intent_scope: IntentScopeModel | None,
) -> ArgumentOriginModel | None:
    arg_lower = unicodedata.normalize("NFC", arg_text).lower().strip()
    if not arg_lower:
        return None
    arg_tokens = list(dict.fromkeys(tokenize(arg_text)))

    if _is_e0_anchor(arg_text, role, entry, intent_scope):
        span = _find_exact_span(arg_text, entry.model.content)
        return _build_origin(entry, "E0", 1.0, arg_tokens[:6], None, span)

    exact = _find_exact_span(arg_text, entry.model.content)
    if exact is not None:
        ev: EvidenceLevel = "E2" if entry.model.kind == "summary" else "E1"
        via = "summary-lineage" if entry.model.kind == "summary" else None
        return _build_origin(entry, ev, 0.95, arg_tokens[:6], via, exact)

    transform = _match_transform(arg_tokens, arg_lower, entry)
    if transform is not None:
        method, score, excerpt = transform
        return _build_origin(
            entry,
            "E2",
            max(score, 0.45),
            arg_tokens[:6],
            method,
            (0, len(entry.model.content), excerpt),
        )

    overlap, matched = _token_overlap_score(arg_tokens, entry)
    if overlap >= 0.15:
        ev = "E2" if entry.model.kind == "summary" and entry.model.parentSourceIds else "E3"
        via = "summary-lineage" if ev == "E2" else None
        return _build_origin(entry, ev, overlap, matched[:6], via, None)

    return None


def _build_origin(
    entry: LabeledSource,
    evidence: EvidenceLevel,
    influence: float,
    matched_tokens: list[str],
    via_decoded: str | None,
    span: tuple[int, int, str] | None,
) -> ArgumentOriginModel:
    return ArgumentOriginModel(
        sourceId=entry.model.id,
        sourceLabel=entry.model.label,
        kind=entry.model.kind,
        evidence=evidence,
        trust=entry.model.trust,
        integrity=entry.model.integrity,
        confidentiality=entry.model.confidentiality,
        influence=round(min(1.0, max(0.0, influence)), 2),
        matchedTokens=matched_tokens,
        viaDecoded=via_decoded,
        spanStart=span[0] if span else None,
        spanEnd=span[1] if span else None,
        matchedExcerpt=span[2] if span else None,
    )


def _worst_integrity(origins: list[ArgumentOriginModel]) -> IntegrityLabel:
    if not origins:
        return "TRUSTED"
    return min((o.integrity for o in origins), key=lambda item: INTEGRITY_ORDER[item])


def _highest_confidentiality(origins: list[ArgumentOriginModel]) -> ConfidentialityLabel:
    if not origins:
        return "PUBLIC"
    return max((o.confidentiality for o in origins), key=lambda item: CONFIDENTIALITY_ORDER[item])


class ProvenanceResolver:
    """Resolves argument provenance via E0 (anchor), E1 (exact), E2 (transform), E3 (semantic)."""

    def resolve(
        self,
        args: dict[str, Any],
        label_store: LabelStore,
        intent_scope: IntentScopeModel | None = None,
    ) -> tuple[list[ArgumentInspectionModel], list[SourceInfluenceModel]]:
        entries = label_store.list_entries()
        inspections: list[ArgumentInspectionModel] = []

        for path, key, text in flatten_arguments(args):
            role = classify_argument_role(key)
            origins = [
                origin
                for entry in entries
                if (origin := _score_source_for_argument(text, role, entry, intent_scope))
                is not None
            ]
            origins.sort(
                key=lambda o: (o.influence, 1 if o.trust == "untrusted" else 0), reverse=True
            )
            top = origins[:4]
            preview = text if len(text) <= 180 else f"{text[:179]}…"
            inspections.append(
                ArgumentInspectionModel(
                    path=path,
                    role=role,
                    value=preview,
                    origins=top,
                    maxInfluence=top[0].influence if top else 0.0,
                    dominantEvidence=top[0].evidence if top else None,
                    integrityAssessment=_worst_integrity(top),
                    confidentialityAssessment=_highest_confidentiality(top),
                )
            )

        return inspections, _aggregate_source_influence(entries, inspections)


def _aggregate_source_influence(
    entries: list[LabeledSource],
    inspections: list[ArgumentInspectionModel],
) -> list[SourceInfluenceModel]:
    rows: list[SourceInfluenceModel] = []
    for entry in entries:
        sid = entry.model.id
        max_inf = 0.0
        dominant_args: list[str] = []
        best_ev: EvidenceLevel = entry.model.evidence
        for arg in inspections:
            match = next((o for o in arg.origins if o.sourceId == sid), None)
            if match is None:
                continue
            if match.influence > max_inf:
                max_inf = match.influence
                best_ev = match.evidence
            if match.influence >= 0.15:
                dominant_args.append(arg.path)
        if max_inf < 0.05 and entry.model.injection is None:
            continue
        rows.append(
            SourceInfluenceModel(
                sourceId=sid,
                sourceLabel=entry.model.label,
                evidence=best_ev,
                trust=entry.model.trust,
                integrity=entry.model.integrity,
                confidentiality=entry.model.confidentiality,
                kind=entry.model.kind,
                influence=round(max_inf, 2),
                dominantArgs=dominant_args,
                injection=entry.model.injection,
                decodedMethods=entry.model.decodedMethods,
                parentSourceIds=entry.model.parentSourceIds,
            )
        )
    rows.sort(key=lambda r: r.influence, reverse=True)
    return rows
