# AEGIS System Architecture

```text
FRONTEND (React 18 + Vite + TypeScript + Tailwind + React Flow)
    │  HTTP /api/v1/aegis/*
    ▼
AEGIS BACKEND API (FastAPI — backend/app/api/router.py)
    │
    ▼
INTENT COMPILER (backend/app/agents/intent_compiler.py)
    │  E0 task scope + validated scoped delegations (rejects LLM self-grants)
    ▼
AGENT ORCHESTRATOR (backend/app/agents/orchestrator.py)
    │  Proposed tool call
    ▼
AEGIS SECURITY GATE (backend/app/middleware/gate.py)
    ├── AgentShield Core Reference Monitor (backend/agentshield)
    │     • Policy v2 manifest + SHA-256 digest
    │     • deny_glob / run_shell / lethal trifecta rules
    │     • Canary leak detection & output delimiting
    │     • AegisMultilingualDetector (EN/HI/MR + Base64/Hex)
    │     • Ed25519 checkpoint-signed AuditLog
    ├── Label Store & Provenance Resolver (E0–E3)
    │     • Multi-encoding decoding (zero-width, HTML, Base64, Hex, URL, ROT13)
    │     • Transitive summary taint propagation
    │     • Argument-level roles, spans, integrity & confidentiality
    ├── Deterministic Policy Engine (BLOCK > ASK > ALLOW)
    └── Advisory E4 Counterfactual Probe (masked replay; never alters verdicts)
    │
    ▼
CONTROLLED TOOL EXECUTION (backend/app/tools/sandbox_registry.py)
    │  Single-use HMAC GateCapabilityToken (SecurityBypassError on bypass)
    ▼
CAUSAL TRACE WRITER + 16-TABLE SQL DATABASE + AGENTSHIELD AUDIT CHAIN
    │
    ▼
AEGIS SECURITY CONSOLE (Overview, Playground, Monitor, Trace, Policy, Evaluation)
```

## Security Guarantees & OWASP Mapping

- **Suite coverage**: `31` isolated synthetic scenarios (`23` distinct attack variants including `6` Hindi/Marathi attacks + `8` benign workflows).
- **OWASP editions**: Mapped explicitly to **OWASP Top 10 for LLM Applications (2025)** (`LLM01:2025`, `LLM02:2025`, `LLM06:2025`, `LLM07:2025`) and **OWASP Top 10 for Agentic Applications (2026)** (`ASI01:2026`, `ASI02:2026`, `ASI03:2026`, `ASI05:2026`, `ASI06:2026`, `ASI09:2026`).

1. **Zero Execution on BLOCK**: Tool handlers are never invoked when a decision is `BLOCK`; `GateCapabilityToken` is never minted.
2. **Pause on ASK**: Execution halts with `status="needs_approval"` and `executionCount=0` until an operator approves via `POST /api/v1/aegis/approvals/{run_id}/resolve`.
3. **AgentShield Fail-Closed Composition**: AgentShield `Verdict.DENY` always forces `BLOCK` and cannot be loosened by AEGIS policy edits.
4. **No Summary Laundering**: Derived summaries inherit worst-case integrity (`min`) and confidentiality (`max`) from transitive parents.
5. **E3/E4 Non-Authority**: Semantic similarity (`E3`) never independently grants trust; counterfactual probes (`E4`) are strictly advisory.
6. **No LLM Policy Self-Modification**: `/policy/revisions`, `/policy/restore`, and `/reset` reject `X-Aegis-Actor: agent|llm|tool|model` and non-`admin` roles with `HTTP 403`.
