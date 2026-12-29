# Getting Started with AEGIS

## Prerequisites

- **Python** `3.11` or `3.12` (and `uv` recommended)
- **Node.js** `18+` (Vite 5 / React 18)

## Environment Variables

### Backend (`backend/.env`, copied from `backend/.env.example`)
- `AEGIS_DATABASE_URL` *(optional)* — PostgreSQL/Supabase connection URL. When unset, defaults to SQLite at `backend/data/aegis.db`.
- `AEGIS_DATA_DIR` *(optional)* — Override directory for `aegis.db`, `agentshield_audit.jsonl`, and `audit_ed25519.pem`.
- `AEGIS_OPERATOR_TOKEN` *(optional)* — When set, privileged actions require matching `X-Aegis-Token`.
- `AEGIS_LLM_API_KEY` *(optional)* — Enables OpenAI-compatible planner mode indicator (defaults to deterministic sandbox planner).
- `CORS_ALLOW_ORIGIN` *(optional)* — Comma-separated extra allowed origins.

### Frontend (`frontend/.env`, copied from `frontend/.env.example`)
- `VITE_AEGIS_BACKEND_URL` — Proxy target for `/api` during dev (defaults to `http://127.0.0.1:8000`).

## Running Locally (PowerShell)

```powershell
# 1. Start backend (port 8000)
Set-Location backend
.\.venv\Scripts\uvicorn.exe app.main:app --host 127.0.0.1 --port 8000

# 2. Start frontend (port 5174) in a second terminal
Set-Location frontend
npm run dev
```

Open `http://127.0.0.1:5174/` for the AEGIS Security Console, `http://127.0.0.1:8000/docs` for interactive OpenAPI docs, and `http://127.0.0.1:5174/api/v1/aegis/audit/flow-html` for AgentShield's signed audit flow graph.
