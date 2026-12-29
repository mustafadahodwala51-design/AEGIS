# AgentShield Integration & Component Mapping

## Upstream Attribution

- **Repository**: https://github.com/AdityaBelhekar/AgentShield
- **Version / Commit**: `agentshield-x==0.3.0` (`b6be382`)
- **License**: MIT License — `Copyright (c) 2025 GroundTruth (Aditya Belhekar)` (see [LICENSE](./LICENSE))
- **Role in AEGIS**: Provides the isolated, fail-closed reference monitor, cryptographic audit log, secret scanner, canary/spotlighting helpers, and policy manifest engine wrapped by `backend/app/security/agentshield_bridge.py`.

Upstream files under `backend/agentshield/` are kept unmodified (including `pyproject.toml`, `agentshield/`, `tests/`, `docs/`, and `examples/`).

## Component Mapping (AgentShield → AEGIS)

| Capability | Classification | AgentShield Module | AEGIS Module / Location |
|---|---|---|---|
| Pre-execution reference monitor | **Reused directly** | `agentshield.shield.Shield`, `EnforcementEngine` | `backend/app/security/agentshield_bridge.py` + `backend/app/middleware/gate.py` |
| Policy v2 manifest & SHA-256 digest | **Reused directly** | `agentshield.policy.Policy`, `load_policy` | `build_agentshield_policy()` in `agentshield_bridge.py` |
| Session taint & decision primitives | **Reused directly** | `agentshield.session` (`Session`, `Label`, `Verdict`, `ToolCall`, `Decision`) | `backend/app/security/agentshield_bridge.py` |
| Glob/path argument checks & lethal trifecta flow | **Reused directly** | `agentshield.arguments` (`deny_glob`, `sensitive_glob`), flow rule | `build_agentshield_policy()` (`read_file`/`write_file` deny globs, `run_shell: deny`) |
| Secret detection & redaction | **Reused directly** | `agentshield.secrets` (`find_secret`, `redact`) | `backend/app/security/label_store/store.py` & `backend/app/agents/orchestrator.py` |
| Canary leak detection & output delimiting | **Reused directly** | `agentshield.spotlight` (`canary_instruction`, `delimit`) | `AgentShieldRuntime.record_result()` in `agentshield_bridge.py` |
| Signed SHA-256 hash-chained audit log | **Reused directly** | `agentshield.audit` (`AuditLog`, `verify_audit`, Ed25519 checkpoints) | `backend/data/agentshield_audit.jsonl` + `/api/v1/aegis/audit/verify` |
| Audit flow graph HTML viewer | **Reused directly** | `agentshield.ui.render_html` | `GET /api/v1/aegis/audit/flow-html` |
| Prompt-injection detector protocol | **Extended** | `agentshield.detectors.Detector` | `AegisMultilingualDetector` (EN / HI / MR + Base64 / Hex payloads) |
| Intent Compiler (E0 scope & grant rejection) | **Implemented in AEGIS** | — | `backend/app/agents/intent_compiler.py` |
| Multi-encoding Label Store & summary taint | **Implemented in AEGIS** | Uses `find_secret()` | `backend/app/security/label_store/store.py` |
| Argument-level Provenance Resolver (E0–E3) | **Implemented in AEGIS** | — | `backend/app/security/provenance/resolver.py` |
| Deterministic Policy Engine & scoped delegations | **Implemented in AEGIS** | Composed via `BLOCK > ASK > ALLOW` | `backend/app/security/policy_engine/engine.py` |
| Single-use HMAC capability tokens | **Implemented in AEGIS** | — | `backend/app/security/enforcement/capabilities.py` |
| Advisory E4 Counterfactual Probe | **Implemented in AEGIS** | — | `backend/app/security/counterfactual/probe.py` |
| Causal Trace Writer & 16-table SQL storage | **Implemented in AEGIS** | Complements `AuditLog` | `backend/app/tracing/trace_writer.py` & `backend/app/database/session.py` |
| Evaluation Lab Engine (19 synthetic scenarios) | **Implemented in AEGIS** | — | `backend/app/evaluation/evaluator.py` & `backend/app/agents/scenarios.py` |
| FastAPI REST API (`/api/v1/aegis/*`) | **Implemented in AEGIS** | — | `backend/app/api/router.py` & `backend/app/main.py` |

## Composition Rule

`backend/app/middleware/gate.py` enforces strict `BLOCK > ASK > ALLOW` precedence across AgentShield and AEGIS:
- AgentShield `Verdict.DENY` **always** forces `BLOCK` and cannot be loosened by AEGIS rules or E4 probes.
- AgentShield `Verdict.ASK` escalates an AEGIS `ALLOW` to `ASK` unless a validated scoped delegation matches with untrusted influence `< 0.3`.
- E4 counterfactual probes are strictly advisory and never alter an enforced decision.

## Running Upstream AgentShield Tests

From `backend/` (using the shared virtualenv):

```powershell
.\.venv\Scripts\pytest.exe agentshield\tests -v
```
