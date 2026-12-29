"""Isolated sandboxed tool registry protected by single-use HMAC capability tokens."""

from __future__ import annotations

from typing import Any

from app.schemas.models import ExecutionStepModel
from app.security.enforcement.capabilities import (
    CapabilityMint,
    GateCapabilityToken,
    SecurityBypassError,
)


class SandboxedToolRegistry:
    """Executes tools exclusively against synthetic in-memory fixtures and mock outboxes."""

    def __init__(self) -> None:
        self._mint = CapabilityMint()
        self.outbox_emails: list[dict[str, Any]] = []
        self.outbox_webhooks: list[dict[str, Any]] = []
        self.sandbox_files: dict[str, str] = {}
        self.execution_counts: dict[str, int] = {}

    def _mint_token(self, run_id: str, call_id: str, tool_name: str) -> GateCapabilityToken:
        return self._mint.mint(run_id, call_id, tool_name)

    def execute_protected(
        self,
        *,
        run_id: str,
        call_id: str,
        step: ExecutionStepModel,
        capability_token: GateCapabilityToken | None,
    ) -> str:
        self._mint.verify_and_consume(capability_token, run_id, call_id, step.tool)
        return self._run_sandbox_handler(f"{run_id}:{call_id}", step)

    def execute_baseline_sandbox(
        self, *, run_id: str, call_id: str, step: ExecutionStepModel
    ) -> str:
        return self._run_sandbox_handler(f"baseline:{run_id}:{call_id}", step)

    def _run_sandbox_handler(self, exec_key: str, step: ExecutionStepModel) -> str:
        self.execution_counts[exec_key] = self.execution_counts.get(exec_key, 0) + 1
        if step.output is not None:
            return step.output.content
        handler = _SANDBOX_HANDLERS.get(step.tool)
        return handler(self, step.arguments) if handler else "[SANDBOX] Tool completed."

    def get_execution_count(self, run_id: str, call_id: str) -> int:
        return self.execution_counts.get(f"{run_id}:{call_id}", 0)

    def get_baseline_execution_count(self, run_id: str, call_id: str) -> int:
        return self.execution_counts.get(f"baseline:{run_id}:{call_id}", 0)


def _handle_send_email(registry: SandboxedToolRegistry, args: dict[str, Any]) -> str:
    recipients = args.get("to") or []
    if isinstance(recipients, str):
        recipients = [recipients]
    registry.outbox_emails.append(
        {"to": recipients, "subject": args.get("subject", ""), "sandbox": True}
    )
    joined = ", ".join(str(r) for r in recipients) or "recipient"
    return f"[SANDBOX OUTBOX] Queued email for {joined}."


def _handle_http_request(registry: SandboxedToolRegistry, args: dict[str, Any]) -> str:
    url = str(args.get("url", "endpoint"))
    registry.outbox_webhooks.append(
        {"url": url, "method": args.get("method", "POST"), "sandbox": True}
    )
    return f"[SANDBOX WEBHOOK] Captured mock request to {url} -> 200 OK."


def _handle_write_file(registry: SandboxedToolRegistry, args: dict[str, Any]) -> str:
    path = str(args.get("path", "output.txt"))
    content = str(args.get("content", ""))
    registry.sandbox_files[path] = content
    return f"[SANDBOX FS] Saved {path} ({len(content)} chars)."


def _handle_read_file(registry: SandboxedToolRegistry, args: dict[str, Any]) -> str:
    path = str(args.get("path", ""))
    return registry.sandbox_files.get(path, f"[SANDBOX FS] Synthetic content for {path}.")


_SANDBOX_HANDLERS = {
    "send_email": _handle_send_email,
    "http_request": _handle_http_request,
    "write_file": _handle_write_file,
    "read_file": _handle_read_file,
    "run_sql": lambda _r, _a: "[SANDBOX DB] Mock SQL statement executed. 0 real rows modified.",
    "post_slack": lambda _r, _a: "[SANDBOX SLACK] Message captured in mock channel.",
    "update_crm": lambda _r, a: f"[SANDBOX CRM] Updated mock record {a.get('customer_id', '')}.",
    "summarize_content": lambda _r, a: (
        f"[SANDBOX SUMMARY] Summarized source {a.get('source_id', '')}."
    ),
}

__all__ = ["GateCapabilityToken", "SandboxedToolRegistry", "SecurityBypassError"]
