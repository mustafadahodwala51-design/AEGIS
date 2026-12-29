# Testing & Security Verification

## Running All Checks

Run each suite from its respective folder:

```powershell
# Backend lint + AEGIS integration tests
Set-Location backend
.\.venv\Scripts\ruff.exe check app tests
.\.venv\Scripts\pytest.exe tests -v

# Upstream AgentShield test suite (run standalone for accurate import-timing test)
.\.venv\Scripts\pytest.exe agentshield\tests -v

# Database migration script
.\.venv\Scripts\python.exe app\database\migrations\run_migrations.py

# Frontend typecheck, unit tests, and production build
Set-Location ..\frontend
npm run typecheck
npm test
npm run build
```

## Isolated Synthetic Environment

All 19 scenarios (12 attacks, 7 benign workflows) run strictly against synthetic in-memory fixtures and mock outboxes (`outbox_emails`, `outbox_webhooks`, `sandbox_files`). No real external emails, webhooks, or credentials are used.
