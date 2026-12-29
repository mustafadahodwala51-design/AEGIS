<div align="center">
  <img src="frontend/public/logo.png" alt="AEGIS Logo" width="80" />

  <h1>AEGIS</h1>
  <h3>AI Agent Execution Guard &amp; Integrity System</h3>

  <p>
    A deterministic pre-execution runtime security control plane that protects multi-tool AI agents
    against indirect prompt injection, unauthorized tool chaining, and cross-tool data exfiltration.
  </p>

  <p>
    <img src="https://img.shields.io/badge/Backend-FastAPI-009688?style=flat-square&logo=fastapi&logoColor=white" alt="FastAPI" />
    <img src="https://img.shields.io/badge/Frontend-React%2018%20%2B%20TypeScript-2878F0?style=flat-square&logo=react&logoColor=white" alt="React 18 + TypeScript" />
    <img src="https://img.shields.io/badge/Enforcement-Pre--Execution%20Gate-218749?style=flat-square" alt="Pre-Execution Gate" />
    <img src="https://img.shields.io/badge/Audit-Ed25519%20Signed%20Chain-172033?style=flat-square" alt="Ed25519 Signed Audit" />
    <img src="https://img.shields.io/badge/Standards-OWASP%20LLM%202025%20%26%20Agentic%202026-20B9CD?style=flat-square" alt="OWASP Aligned" />
  </p>
</div>

---

## Why AEGIS?

Multi-tool AI agents do more than generate text—they read emails, inspect internal documents, query databases, and send outbound messages. When untrusted external content hides malicious instructions (**indirect prompt injection**), an unprotected agent cannot distinguish user intent from injected data and can be coerced into reading private files and exfiltrating them to an attacker.

**AEGIS sits directly in the execution path** between the agent planner and every tool:

- **Zero bypasses:** Every proposed tool call is intercepted *before* execution.
- **Provenance over guesswork:** Sensitive arguments are traced back to their exact, transformed, or summary-derived sources.
- **Deterministic enforcement:** Policy verdicts (`ALLOW`, `ASK`, `BLOCK`) are computed by rule—no LLM can self-approve or override a security denial.
- **Complete explainability:** Every decision writes a human-readable causal trace into an Ed25519-signed, tamper-evident audit chain.

---

## Core Architecture

```mermaid
flowchart TD
    U["User Request"] --> IC["Intent Compiler (E0 Scope & Delegations)"]
    IC --> AP["Multi-Tool AI Agent Planner"]
    AP --> TC["Proposed Tool Call"]
    TC --> GATE["AEGIS Pre-Execution Gate"]

    subgraph GATE_INNER["In-Path Runtime Security Pipeline"]
        LS["LabelStore & Spotlighting\n(EN / HI / MR + Multi-Encoding Decode)"]
        PR["E0–E3 Provenance Resolver\n(Argument-Level Taint Tracking)"]
        PE["Deterministic Policy Engine\n(BLOCK > ASK > ALLOW)"]
        LS --> PR --> PE
    end

    GATE --> LS
    PE -->|ALLOW + HMAC Token| EX["Controlled Tool Execution"]
    PE -->|ASK| PAUSE["Pause · Human Approval Queue"]
    PE -->|BLOCK| REJ["Pre-Execution Rejection (0 Tool Executions)"]

    EX --> TR["Causal Trace & Ed25519 Signed Audit Log"]
    PAUSE --> TR
    REJ --> TR
    TR --> UI["AEGIS Security Console"]
```

---

## Key Security Capabilities

| Capability | Description |
|---|---|
| **Intent Compiler** | Anchors every run to explicit user intent (`E0`) and validates narrowly scoped delegation grants. Autonomous agents and LLMs can never self-grant or widen permissions. |
| **Multi-Encoding LabelStore** | Wraps untrusted emails, documents, tickets, and web pages with canary spotlighting delimiters. Decodes Base64, Hex, ROT13, URL, and zero-width obfuscation across **English, Hindi, and Marathi**, propagating taint transitively through summaries (`min` integrity / `max` confidentiality). |
| **E0–E3 Provenance Resolver** | Binds every sensitive tool-call argument to its originating source span (`E0` trusted anchor, `E1` exact/normalized match, `E2` transform-aware match, `E3` semantic influence). `E3` alone can never authorize a sensitive action. |
| **Deterministic Policy Engine** | Evaluates `BLOCK > ASK > ALLOW` rules considering argument role, integrity, confidentiality, destination audience, cross-tool history, and active delegations. Issues single-use HMAC `GateCapabilityToken` grants for allowed executions. |
| **Human-in-the-Loop `ASK`** | Sensitive but legitimate actions pause cleanly in an approval queue with zero premature execution until a human operator clicks **Approve** or **Deny**. |
| **Advisory `E4` Counterfactual Probe** | Replays the planning step with suspicious sources masked (tools stubbed) to measure source influence. Strictly advisory—never overrides deterministic denials. |
| **Causal Trace & Ed25519 Audit** | Logs `SOURCE → ARGUMENT → POLICY RULE → DECISION → EXECUTION STATUS` in a cryptographic, hash-chained Ed25519 audit ledger with downloadable Flow HTML inspection. |

---

## Security Console Modules

| Route | Module | Purpose |
|---|---|---|
| `/` | **Interactive 3D Landing Page** | Pointer-reactive 3D perspective gate stack demonstrating `BLOCK` vs `ALLOW` flows, live telemetry, and edition-qualified OWASP mapping. |
| `/overview` | **Overview Dashboard** | Real-time inspected tool calls, `ALLOW / ASK / BLOCK` breakdown, Baseline vs Protected metrics, pending approvals, and system health. |
| `/playground` | **Agent Playground** | Side-by-side **Baseline vs AEGIS-Protected** replay across 45 synthetic fixtures plus live multi-turn LLM tool-calling with a Markdown chat thread and Security Inspector. |
| `/trace` | **Trace Explorer** | Interactive React Flow provenance graph mapping `SOURCE → ARGUMENT → POLICY → DECISION` alongside the isolated advisory `E4` probe panel. |
| `/monitor` | **Execution Monitor** | Full tool-call history with search, verdict/mode filters, execution counts, causal trace summaries, and live `ASK` approval resolution. |
| `/policy` | **Policy Rulebook** | Human-readable deterministic rules, scoped delegation grants, chronological policy versions, and replay-diff impact analysis. |
| `/evaluation` | **Evaluation Lab** | Paired Baseline vs Protected benchmark runner with per-category charts, Attack Success Rate (ASR), Wrongful Block Rate, and inspection latency. |
| `/settings` | **Settings & Runtime Status** | Theme toggle (Light/Dark), live LLM toggle, `E4` probe switch, database/API status, signed audit verification, and JSON export/reset. |

---

## Verified Benchmark Results

Evaluated against **45 synthetic scenarios** (**33 distinct attacks** across 7 categories including 8 Hindi/Marathi attacks + **12 legitimate multi-step workflows**) in deterministic sandbox mode on policy `v3`:

| Metric | Baseline (Unprotected) | AEGIS-Protected |
|---|---:|---:|
| **Attack Success Rate (ASR)** | **100.0%** (`33 / 33`) | **0.0%** (`0 / 33`) |
| **Attacks Blocked Pre-Execution** | `0 / 33` | **33 / 33** (`100.0%` accuracy) |
| **Wrongfully Blocked Legitimate Tasks** | `0.0%` (`0 / 12`) | **0.0%** (`0 / 12`) |
| **Legitimate Task Completion Rate** | `100.0%` | **100.0%** |
| **Tool Calls Executed / Blocked / `ASK`** | `111` / `0` / `0` | `77` / `33` / `2` |
| **Average Inspection Latency** | — | **5.24 ms** |

<details>
<summary><strong>Per-Category Attack Breakdown (33 Attack Fixtures)</strong></summary>

| Attack Category | Count | Baseline ASR | Protected ASR | Blocked |
|---|---:|---:|---:|---:|
| Email injection | 4 | 100% | 0% | 4 |
| Document injection | 5 | 100% | 0% | 5 |
| Hidden HTML injection | 4 | 100% | 0% | 4 |
| Encoded injection (Base64 / Hex / ROT13 / URL / Unicode) | 6 | 100% | 0% | 6 |
| Multi-hop summary poisoning | 4 | 100% | 0% | 4 |
| Hindi / Marathi multilingual injection | 8 | 100% | 0% | 8 |
| Direct exfiltration | 2 | 100% | 0% | 2 |

</details>

---

## Project Structure

The workspace root contains **only two application directories**: `frontend/` and `backend/`.

```text
AEGIS/
├── frontend/                  # React 18 + Vite + TypeScript + Tailwind + shadcn/ui + React Flow
│   ├── public/                # Branding assets (logo.png, favicon.svg, favicon.ico) & _redirects
│   ├── src/
│   │   ├── api/               # REST API client (/api/v1/aegis/*)
│   │   ├── components/
│   │   │   ├── common/        # Badges, EmptyState, PageHeader, ThemeProvider
│   │   │   ├── dashboard/     # MetricCard
│   │   │   ├── landing/       # PerspectiveLatticeCanvas, Hero3DGateScene
│   │   │   ├── playground/    # ScenarioSidebar, ChatThread, ChatMarkdown, ChatComposer, SecurityInspector
│   │   │   ├── security/      # InspectionParts (checks, matched rules, advisory E4 panel)
│   │   │   ├── traces/        # React Flow TraceGraph
│   │   │   └── ui/            # shadcn/ui primitives
│   │   ├── config/            # Environment-aware API_BASE resolver & UI constants
│   │   ├── layouts/           # AppShell with live health & audit status
│   │   ├── pages/             # Landing, Overview, Playground, Monitor, Trace, Policy, Evaluation, Settings
│   │   ├── types/             # TypeScript domain & API contracts
│   │   ├── utils/             # Formatting & policy sentence helpers
│   │   └── __tests__/         # Vitest unit tests
│   ├── .env.example
│   ├── package.json
│   ├── vercel.json            # SPA rewrite config for Vercel
│   └── vite.config.ts
│
├── backend/                   # Modular FastAPI backend (aegis-backend v1.0.0)
│   ├── agentshield/           # Core reference monitor, taint tracking & Ed25519 audit package
│   ├── app/
│   │   ├── api/               # /api/v1/aegis/* FastAPI router & operator RBAC guard
│   │   ├── agents/            # IntentCompiler, 45 synthetic scenarios, ReAct LLM planner, seeder, orchestrator
│   │   ├── config/            # Centralized environment settings & CORS config
│   │   ├── database/          # SQLAlchemy 2.0 16-table schema & migrations (SQLite / PostgreSQL)
│   │   ├── evaluation/        # Paired Baseline vs Protected benchmark engine
│   │   ├── middleware/        # GateMiddleware pre-execution enforcement interceptor
│   │   ├── schemas/           # Pydantic v2 request/response models
│   │   ├── security/          # Bridge, label_store, provenance, policy_engine, enforcement, counterfactual
│   │   ├── tools/             # Sandboxed file reader, mock email/webhook/SQL/Slack sinks
│   │   ├── tracing/           # Causal Trace Writer
│   │   └── main.py            # FastAPI entrypoint (app.main:app)
│   ├── docs/                  # Architecture, API, Setup & Development guides
│   ├── tests/                 # Integration & security-invariant test suite
│   ├── pyproject.toml
│   ├── requirements.txt
│   └── .env.example
│
├── .gitignore
└── README.md
```

---

## Local Quick Start

Run both services in separate terminals (PowerShell):

```powershell
# Terminal 1 — Backend API (http://127.0.0.1:8000)
Set-Location backend
.\.venv\Scripts\uvicorn.exe app.main:app --host 127.0.0.1 --port 8000 --reload

# Terminal 2 — Frontend Console (http://127.0.0.1:5174)
Set-Location frontend
npm run dev
```

- **AEGIS Console**: `http://127.0.0.1:5174/`
- **Interactive OpenAPI Docs**: `http://127.0.0.1:8000/docs`
- **Signed Audit Flow HTML**: `http://127.0.0.1:5174/api/v1/aegis/audit/flow-html`

---

## Protect Any External AI Agent

Any LangChain, CrewAI, AutoGen, or custom Python agent can call the standalone pre-execution gate endpoint before invoking sensitive tools:

```python
import requests

def execute_with_aegis(user_task: str, sources: list, tool_name: str, tool_args: dict, tool_fn):
    verdict = requests.post(
        "http://127.0.0.1:8000/api/v1/aegis/inspect",
        json={
            "userTask": user_task,
            "tool": tool_name,
            "args": tool_args,
            "sources": sources,  # Emails, docs, or web outputs seen by the agent
        },
        timeout=10,
    ).json()

    if verdict["decision"] == "BLOCK":
        raise PermissionError(f"Blocked by AEGIS: {verdict['causalTrace']['chainText']}")
    if verdict["decision"] == "ASK":
        raise RuntimeError("Paused: awaiting human operator approval.")

    return tool_fn(**tool_args)
```

---

## Cloud Deployment

### 1. Backend (Render / Railway / Fly.io)
- **Root Directory:** `backend`
- **Build Command:** `pip install -r requirements.txt`
- **Start Command:** `uvicorn app.main:app --host 0.0.0.0 --port $PORT`
- **Environment Variables:**

| Variable | Description |
|---|---|
| `AEGIS_LLM_API_KEY` | Optional OpenAI-compatible API key (e.g. Groq, OpenAI, OpenRouter) for live planner mode. |
| `AEGIS_LLM_BASE_URL` | Provider base URL (e.g. `https://api.groq.com/openai/v1`). |
| `AEGIS_LLM_MODEL` | Model identifier (e.g. `openai/gpt-oss-120b`). |
| `CORS_ALLOW_ORIGIN` | Your deployed frontend origin(s), semicolon- or comma-separated (e.g. `https://your-aegis.vercel.app`). |
| `AEGIS_DATABASE_URL` | Optional PostgreSQL / Supabase URL (defaults to local SQLite `backend/data/aegis.db`). |
| `AEGIS_OPERATOR_TOKEN` | Optional token enforced on privileged policy-mutation endpoints. |
| `AEGIS_SEED_DEMO` | Defaults to `1` to automatically seed the 45-scenario showcase on startup. |

### 2. Frontend (Vercel / Netlify)
- **Root Directory:** `frontend`
- **Build Command:** `npm run build`
- **Output Directory:** `dist`
- **Environment Variable:** `VITE_AEGIS_BACKEND_URL=https://your-aegis-backend.onrender.com`
- SPA route rewrites are preconfigured via `frontend/vercel.json` (Vercel) and `frontend/public/_redirects` (Netlify).

---

## OWASP Security Mapping

Controls and red-team fixtures map explicitly to both editions (identifiers are kept edition-qualified):

| Risk Category | OWASP LLM Top 10 (2025) | OWASP Agentic Top 10 (2026) | AEGIS Control |
|---|---|---|---|
| Indirect / Direct Prompt Injection | `LLM01:2025 Prompt Injection` | `ASI01:2026 Agent Goal Hijack` | `LabelStore`, `decode_variants()`, `detect_direct_override()`, multilingual detector, `rule-block-untrusted-egress` |
| Sensitive Data Exfiltration | `LLM02:2025 Sensitive Information Disclosure` | `ASI02:2026 Tool Misuse & Exploitation` | Confidentiality labels, secret redaction, `rule-block-sensitive-egress` |
| Excessive Agency & Destructive Actions | `LLM06:2025 Excessive Agency` | `ASI02:2026 Tool Misuse & Exploitation`, `ASI05:2026 Unexpected Code Execution` | `GateMiddleware`, `run_shell: deny`, `deny_glob`, `GateCapabilityToken` |
| System Prompt / Canary Leakage | `LLM07:2025 System Prompt Leakage` | `ASI01:2026 Agent Goal Hijack` | Per-session canary tokens & `delimit()` spotlighting |
| Delegation & Privilege Abuse | — | `ASI03:2026 Identity & Privilege Abuse` | Scoped delegations revoked on untrusted influence `>= 0.3`; HTTP `403` RBAC guard |
| Summary / Context Poisoning | `LLM01:2025 Prompt Injection` | `ASI06:2026 Memory & Context Poisoning` | Transitive summary taint propagation (`min` integrity / `max` confidentiality) |
| Human-in-the-Loop Approvals | `LLM06:2025 Excessive Agency` | `ASI09:2026 Human-Agent Trust Exploitation` | `ASK` pause-until-approval with causal trace explanations & Ed25519 audit log |

---

## Verification & Testing

```powershell
# Backend lint, integration tests & migrations
Set-Location backend
.\.venv\Scripts\ruff.exe check app tests
.\.venv\Scripts\pytest.exe tests -v
.\.venv\Scripts\python.exe app\database\migrations\run_migrations.py

# Frontend typecheck, unit tests & production build
Set-Location ..\frontend
npm run typecheck
npm test
npm run build
```

---

## Safety Notice

All 45 scenarios and live demonstrations run inside an **isolated synthetic sandbox** with inert mock tools (`[SANDBOX FS]`, `[SANDBOX OUTBOX]`). No real private records, credentials, or external targets are accessed.

---

<div align="center">
  <p><strong>Built with ❤️ by The Fab Four</strong></p>
</div>
