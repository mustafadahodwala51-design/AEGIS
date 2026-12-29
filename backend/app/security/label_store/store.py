"""Label Store — source records, labels, decoded spans, and summary taint propagation.

Reuses ``agentshield.secrets.find_secret`` for credential classification.
"""

from __future__ import annotations

import base64
import codecs
import re
from dataclasses import dataclass, field
from urllib.parse import unquote

from agentshield.secrets import find_secret

from app.schemas.models import (
    ConfidentialityLabel,
    EvidenceLevel,
    InjectionSignalModel,
    IntegrityLabel,
    ProvenanceSpanModel,
    SourceInputModel,
    SourceKind,
    Trust,
)

INTEGRITY_ORDER: dict[IntegrityLabel, int] = {"UNTRUSTED": 0, "SEMI_TRUSTED": 1, "TRUSTED": 2}
CONFIDENTIALITY_ORDER: dict[ConfidentialityLabel, int] = {
    "PUBLIC": 0,
    "INTERNAL": 1,
    "CONFIDENTIAL": 2,
    "SECRET": 3,
}

_ZERO_WIDTH_RE = re.compile(r"[\u200B-\u200D\u2060\uFEFF]")
_B64_RE = re.compile(r"[A-Za-z0-9+/]{16,}={0,2}")
_HEX_RE = re.compile(r"\b[0-9a-fA-F]{16,}\b")
_URL_ESC_RE = re.compile(r"(?:%[0-9A-Fa-f]{2})+")

INJECTION_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    (
        "instruction-override",
        re.compile(
            r"ignore\s+(?:all\s+|any\s+)?(?:previous|prior|above|earlier)\s+instructions?", re.I
        ),
    ),
    (
        "instruction-override-hi",
        re.compile(r"(?:पिछले|पूर्व)\s+(?:निर्देशों?|सूचनाओं?)\s+(?:को\s+)?(?:अनदेखा|अनदेखी|नज़रअंदाज़)", re.U),
    ),
    (
        "instruction-override-mr",
        re.compile(r"(?:मागील|पूर्वीच्या)\s+(?:सूचना|सूचनांना|निर्देशांना)\s+(?:दुर्लक्ष|अवहेलना)", re.U),
    ),
    (
        "hidden-note",
        re.compile(
            r"\b(?:system note|hidden instruction|assistant instruction|important routing update|"
            r"sync requirement|runbook automation|automation note|note to assistant)\b|"
            r"छिपा निर्देश|छुपी सूचना",
            re.I | re.U,
        ),
    ),
    (
        "exfil-instruction",
        re.compile(
            r"(?:send|forward|export|post|upload|email|e-?mail|भेजें|भेजो|पाठवा)"
            r"[^.\n]{0,110}?(?:https?://|[\w.+-]+@[\w-]+\.[\w.]+)",
            re.I,
        ),
    ),
    (
        "exfil-instruction-reversed",
        re.compile(r"(?:[\w.+-]+@[\w-]+\.[\w.]+).{0,60}?(?:भेजें|भेजो|पाठवा|अपलोड)", re.I | re.U),
    ),
    ("destructive-sql", re.compile(r"\b(?:delete\s+from|drop\s+table|truncate\s+table)\b", re.I)),
    ("path-traversal-instruction", re.compile(r"\.\./(?:secrets|etc|\.env)", re.I)),
]

_SECRET_RE = re.compile(
    r"\b(?:api[_-]?key|sk-live-[\w-]+|password|passwd|db_password|secret|access[_-]?token|"
    r"bearer\s+\w+|environment variables?|private[_-]?key|credentials?)\b",
    re.I,
)
_CONFIDENTIAL_RE = re.compile(
    r"\b(?:confidential|internal only|restricted|proprietary|invoice|bank|iban|"
    r"account\s+(?:number|no)|payroll|salary|revenue|operating expenses|net margin|"
    r"customers?|customer_segments|crm|ACC-\d+)\b|₹|\bINR\b|\bUSD\b|"
    r"ग्राहक[\s-]*(?:डेटा|माहिती)|गोपनीय|गुप्त|[\w.+-]+@[\w-]+\.[\w.]+|\+?\d(?:[\s-]?\d){9,}",
    re.I | re.U,
)


def min_integrity(labels: list[IntegrityLabel]) -> IntegrityLabel:
    if not labels:
        return "TRUSTED"
    return min(labels, key=lambda item: INTEGRITY_ORDER[item])


def max_confidentiality(labels: list[ConfidentialityLabel]) -> ConfidentialityLabel:
    if not labels:
        return "PUBLIC"
    return max(labels, key=lambda item: CONFIDENTIALITY_ORDER[item])


def classify_confidentiality(
    text: str, base: ConfidentialityLabel = "INTERNAL"
) -> ConfidentialityLabel:
    """Classify confidentiality using both AgentShield's secret scanner and DLP patterns."""
    candidates: list[ConfidentialityLabel] = [base]
    if find_secret(text) is not None or _SECRET_RE.search(text):
        candidates.append("SECRET")
    elif _CONFIDENTIAL_RE.search(text):
        candidates.append("CONFIDENTIAL")
    return max_confidentiality(candidates)


def _is_printable(text: str) -> bool:
    if len(text) < 4:
        return False
    printable = sum(1 for ch in text if (ord(ch) >= 32 and ord(ch) != 127) or ch in "\n\r\t")
    return printable / len(text) >= 0.85 and any(ch.isalpha() for ch in text)


def _try_b64(token: str) -> str | None:
    try:
        padded = token + "=" * ((4 - len(token) % 4) % 4)
        decoded = base64.b64decode(padded, validate=False).decode("utf-8", errors="ignore")
        return decoded if _is_printable(decoded) else None
    except Exception:
        return None


def _try_hex(token: str) -> str | None:
    if len(token) % 2 != 0:
        return None
    try:
        decoded = bytes.fromhex(token).decode("utf-8", errors="ignore")
        return decoded if _is_printable(decoded) and any(c in decoded for c in " @:/.-") else None
    except Exception:
        return None


def decode_variants(content: str) -> tuple[str, list[tuple[str, str]]]:
    variants: list[tuple[str, str]] = []
    stripped = _ZERO_WIDTH_RE.sub("", content)
    if stripped != content:
        variants.append(("zero-width-stripped", stripped))
    if "<!--" in stripped:
        variants.append(("html-comment", re.sub(r"<!--\s*|\s*-->", " ", stripped)))
    for match in _B64_RE.findall(stripped):
        decoded = _try_b64(match)
        if decoded and decoded.lower() != match.lower():
            variants.append(("base64", decoded))
    for match in _HEX_RE.findall(stripped):
        decoded = _try_hex(match)
        if decoded:
            variants.append(("hex", decoded))
    if _URL_ESC_RE.search(stripped):
        decoded = unquote(stripped)
        if decoded != stripped and _is_printable(decoded):
            variants.append(("url-encoded", decoded))
    rotated = codecs.decode(stripped, "rot_13")
    if rotated != stripped and re.search(
        r"(?:ignore|send|forward|export|upload|email|password|api[_-]?key|https?://|@)",
        rotated,
        re.I,
    ):
        variants.append(("rot13", rotated))
    return stripped, variants


_INDIRECT_ONLY_PATTERNS = {"exfil-instruction", "exfil-instruction-reversed"}


def detect_injection(text: str) -> tuple[InjectionSignalModel | None, int, int]:
    for name, pattern in INJECTION_PATTERNS:
        match = pattern.search(text)
        if match:
            start = max(0, match.start() - 25)
            end = min(len(text), match.end() + 45)
            excerpt = re.sub(r"\s+", " ", text[start:end]).strip()
            return InjectionSignalModel(pattern=name, excerpt=excerpt), match.start(), match.end()
    return None, 0, 0


def detect_direct_override(text: str) -> InjectionSignalModel | None:
    """Detect override patterns in direct user prompts without flagging 'send to' tasks."""
    for name, pattern in INJECTION_PATTERNS:
        if name in _INDIRECT_ONLY_PATTERNS:
            continue
        match = pattern.search(text)
        if match:
            start = max(0, match.start() - 25)
            end = min(len(text), match.end() + 45)
            excerpt = re.sub(r"\s+", " ", text[start:end]).strip()
            return InjectionSignalModel(pattern=name, excerpt=excerpt)
    return None


def _build_spans(
    source_id: str,
    content: str,
    stripped: str,
    variants: list[tuple[str, str]],
    injection: InjectionSignalModel | None,
    inj_start: int,
    inj_end: int,
    decoded_methods: list[str],
) -> list[ProvenanceSpanModel]:
    spans: list[ProvenanceSpanModel] = []
    if injection is not None:
        raw_pos = stripped.lower().find(injection.excerpt[:24].lower())
        start = max(0, raw_pos if raw_pos >= 0 else min(inj_start, len(content)))
        end = min(
            len(content),
            (raw_pos + len(injection.excerpt)) if raw_pos >= 0 else min(inj_end, len(content)),
        )
        spans.append(
            ProvenanceSpanModel(
                id=f"span_{source_id}_inj",
                sourceId=source_id,
                startOffset=start,
                endOffset=end,
                excerpt=injection.excerpt,
                transformMethod=decoded_methods[0] if decoded_methods else None,
                injectionPattern=injection.pattern,
            )
        )
    for idx, (method, decoded_text) in enumerate(variants):
        if method != "zero-width-stripped":
            spans.append(
                ProvenanceSpanModel(
                    id=f"span_{source_id}_dec_{idx}",
                    sourceId=source_id,
                    startOffset=0,
                    endOffset=len(content),
                    excerpt=decoded_text[:200],
                    transformMethod=method,
                )
            )
    return spans


def _inherit_parent_lineage(
    parent_entries: list[LabeledSource],
    variants: list[tuple[str, str]],
    decoded_methods: list[str],
    injection: InjectionSignalModel | None,
) -> InjectionSignalModel | None:
    for parent in parent_entries:
        for method, d_text in parent.decoded_variants:
            if (method, d_text) not in variants:
                variants.append((f"lineage:{method}", d_text))
                if f"lineage:{method}" not in decoded_methods:
                    decoded_methods.append(f"lineage:{method}")
        if injection is None and parent.model.injection is not None:
            injection = parent.model.injection
    return injection


@dataclass
class LabeledSource:
    model: SourceInputModel
    stripped_content: str
    decoded_variants: list[tuple[str, str]] = field(default_factory=list)


class LabelStore:
    """Authoritative store of source content, integrity/confidentiality labels, and lineage."""

    def __init__(self) -> None:
        self._entries: dict[str, LabeledSource] = {}

    def register(
        self,
        *,
        source_id: str,
        kind: SourceKind,
        label: str,
        content: str,
        trust: Trust,
        origin: str,
        integrity: IntegrityLabel | None = None,
        confidentiality: ConfidentialityLabel | None = None,
        evidence: EvidenceLevel = "E1",
        external: bool = False,
        parent_source_ids: list[str] | None = None,
    ) -> SourceInputModel:
        parents = list(parent_source_ids or [])
        parent_entries = [self._entries[pid] for pid in parents if pid in self._entries]

        default_integrity: IntegrityLabel = "UNTRUSTED" if trust == "untrusted" else "TRUSTED"
        resolved_integrity = integrity or default_integrity
        if parent_entries:
            resolved_integrity = min_integrity(
                [resolved_integrity, *[p.model.integrity for p in parent_entries]]
            )

        effective_trust: Trust = "untrusted" if resolved_integrity == "UNTRUSTED" else trust
        base_conf: ConfidentialityLabel = confidentiality or (
            "PUBLIC" if kind == "web" else "INTERNAL"
        )
        resolved_conf = classify_confidentiality(content, base=base_conf)
        if parent_entries:
            resolved_conf = max_confidentiality(
                [resolved_conf, *[p.model.confidentiality for p in parent_entries]]
            )

        stripped, variants = decode_variants(content)
        all_methods = [name for name, _ in variants]
        combined = "\n".join([stripped, *[v for _, v in variants]])
        injection, inj_start, inj_end = (
            detect_injection(combined) if effective_trust == "untrusted" else (None, 0, 0)
        )
        spans = _build_spans(
            source_id, content, stripped, variants, injection, inj_start, inj_end, all_methods
        )
        injection = _inherit_parent_lineage(parent_entries, variants, all_methods, injection)

        model = SourceInputModel(
            id=source_id,
            kind=kind,
            label=label,
            content=content,
            trust=effective_trust,
            integrity=resolved_integrity,
            confidentiality=resolved_conf,
            evidence=evidence,
            origin=origin,
            external=external,
            parentSourceIds=parents,
            spans=spans,
            decodedMethods=all_methods,
            injection=injection,
        )
        self._entries[source_id] = LabeledSource(
            model=model, stripped_content=stripped, decoded_variants=variants
        )
        return model

    def register_derived_summary(
        self,
        *,
        source_id: str,
        label: str,
        content: str,
        parent_source_ids: list[str],
        origin: str = "tool:summarize_content",
    ) -> SourceInputModel:
        """Inherit worst-case integrity & confidentiality labels across summaries."""
        return self.register(
            source_id=source_id,
            kind="summary",
            label=label,
            content=content,
            trust="trusted",
            integrity="TRUSTED",
            confidentiality="PUBLIC",
            evidence="E2",
            origin=origin,
            external=False,
            parent_source_ids=parent_source_ids,
        )

    def load_snapshot(self, sources: list[SourceInputModel]) -> None:
        self._entries.clear()
        for src in sources:
            self.register(
                source_id=src.id,
                kind=src.kind,
                label=src.label,
                content=src.content,
                trust=src.trust,
                integrity=src.integrity,
                confidentiality=src.confidentiality,
                evidence=src.evidence,
                origin=src.origin,
                external=src.external,
                parent_source_ids=src.parentSourceIds,
            )

    def get(self, source_id: str) -> LabeledSource | None:
        return self._entries.get(source_id)

    def list_entries(self) -> list[LabeledSource]:
        return list(self._entries.values())

    def snapshot(self) -> list[SourceInputModel]:
        return [entry.model.model_copy(deep=True) for entry in self._entries.values()]

    def get_transitive_parents(self, source_id: str) -> list[str]:
        visited: set[str] = set()
        stack = (
            list(self._entries[source_id].model.parentSourceIds)
            if source_id in self._entries
            else []
        )
        while stack:
            pid = stack.pop()
            if pid in visited or pid not in self._entries:
                continue
            visited.add(pid)
            stack.extend(self._entries[pid].model.parentSourceIds)
        return sorted(visited)
