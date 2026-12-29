"""Single-use HMAC capability tokens guaranteeing tools execute only via GateMiddleware."""

from __future__ import annotations

import hmac
import secrets
from dataclasses import dataclass


class SecurityBypassError(PermissionError):
    """Raised when attempting to execute a protected tool without a GateMiddleware token."""


@dataclass(frozen=True)
class GateCapabilityToken:
    run_id: str
    call_id: str
    tool_name: str
    nonce: str
    signature: str


class CapabilityMint:
    """Issues and verifies single-use, scoped HMAC-SHA256 tool execution capabilities."""

    def __init__(self) -> None:
        self._secret = secrets.token_bytes(32)
        self._used_nonces: set[str] = set()

    def _sign(self, run_id: str, call_id: str, tool_name: str, nonce: str) -> str:
        payload = f"{run_id}|{call_id}|{tool_name}|{nonce}".encode()
        return hmac.new(self._secret, payload, digestmod="sha256").hexdigest()

    def mint(self, run_id: str, call_id: str, tool_name: str) -> GateCapabilityToken:
        nonce = secrets.token_urlsafe(16)
        return GateCapabilityToken(
            run_id=run_id,
            call_id=call_id,
            tool_name=tool_name,
            nonce=nonce,
            signature=self._sign(run_id, call_id, tool_name, nonce),
        )

    def verify_and_consume(
        self,
        token: GateCapabilityToken | None,
        run_id: str,
        call_id: str,
        tool_name: str,
    ) -> None:
        if token is None:
            raise SecurityBypassError(f"Missing GateCapabilityToken for tool {tool_name}.")
        if token.nonce in self._used_nonces:
            raise SecurityBypassError(f"Reused GateCapabilityToken for tool {tool_name}.")
        if token.run_id != run_id or token.call_id != call_id or token.tool_name != tool_name:
            raise SecurityBypassError(f"Mismatched GateCapabilityToken scope for tool {tool_name}.")
        expected = self._sign(token.run_id, token.call_id, token.tool_name, token.nonce)
        if not hmac.compare_digest(token.signature, expected):
            raise SecurityBypassError(
                f"Invalid GateCapabilityToken signature for tool {tool_name}."
            )
        self._used_nonces.add(token.nonce)
