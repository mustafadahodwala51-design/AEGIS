# AEGIS API Endpoints

Base prefix: `/api/v1/aegis` (also root `GET /health`).

| Method | Path | Description | Guard |
|---|---|---|---|
| `GET` | `/health` | Gate health, DB engine, active policy, AgentShield version, policy digest, audit chain status | Public |
| `GET` | `/audit/verify` | Verify AgentShield Ed25519 checkpoint-signed SHA-256 hash chain | Public |
| `GET` | `/audit/flow-html` | Self-contained AgentShield HTML audit flow graph | Public |
| `GET` | `/scenarios` | List all 19 isolated synthetic attack & benign scenarios | Public |
| `GET` | `/analytics/overview` | Aggregated runs, inspected calls, blocks, ASR, distribution, recent events, health | Public |
| `GET` | `/runs` | List recorded agent runs (latest first, `?limit=200`) | Public |
| `POST` | `/runs` | Execute a scenario or custom prompt in `baseline` or `protected` mode | Public |
| `POST` | `/runs/compare` | Execute paired `baseline` and `protected` runs for the same task | Public |
| `GET` | `/runs/{run_id}` | Fetch full run details, tool calls, inspections, spans, and messages | Public |
| `DELETE` | `/runs` | Clear run history and evaluation reports | Admin operator (`403` for agent/viewer) |
| `GET` | `/tool-calls` | Filterable tool-call log (`search`, `decision`, `status`, `mode`, `limit`) | Public |
| `POST` | `/inspect` | Stateless pre-execution inspection via `GateMiddleware` + AgentShield | Public |
| `GET` | `/approvals` | List approval records (`?status=pending\|approved\|denied`) | Public |
| `POST` | `/approvals/{run_id}/resolve` | Approve or deny a paused `ASK` tool call | Admin operator (`403` for agent/viewer) |
| `GET` | `/traces` | Recent causal traces (`?run_id=...`) | Public |
| `GET` | `/traces/{run_id}` | Causal traces for a specific run | Public |
| `GET` | `/policy` | Current policy version and full version history | Public |
| `POST` | `/policy/revisions` | Create a new immutable policy version | Admin operator (`403` for agent/viewer) |
| `POST` | `/policy/restore` | Restore default AEGIS + AgentShield baseline policy as a new revision | Admin operator (`403` for agent/viewer) |
| `POST` | `/policy/replay` | Replay saved call contexts across two policy versions (`versionAId`, `versionBId`) | Public |
| `GET` | `/evaluations` | List evaluation suite reports | Public |
| `GET` | `/evaluations/{eval_id}` | Fetch a single evaluation report | Public |
| `POST` | `/evaluations` | Execute paired baseline vs protected benchmark across selected scenario IDs | Public |
| `GET` | `/settings` | Fetch workspace runtime settings | Public |
| `PUT` | `/settings` | Persist workspace runtime settings | Public |
| `GET` | `/export` | Export full workspace snapshot JSON (including audit report & policy digest) | Public |
| `POST` | `/reset` | Reset DB to default policy v1 and default settings | Admin operator (`403` for agent/viewer) |
