"""Security controls for the MCP Compliance Server:
- Short-lived HMAC-SHA256 tokens with scope & TTL enforcement
- Append-only JSONL audit logging for every tool invocation
- Prompt-injection detection & untrusted-data framing for external scan output
- Two-step human-approval challenge store for mutating actions (PR proposals)
"""

import base64
from datetime import datetime, timezone
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import secrets
import time
from typing import Any

# Ephemeral runtime key if MCP_SIGNING_SECRET is not provided via environment.
_RUNTIME_SECRET = secrets.token_urlsafe(32)

INJECTION_PATTERNS = [
    re.compile(r"ignore\s+(all\s+)?(previous|prior)\s+instructions", re.IGNORECASE),
    re.compile(r"disregard\s+(the\s+)?system\s+prompt", re.IGNORECASE),
    re.compile(r"(automatically|silently)\s+(approve|merge|execute|run)", re.IGNORECASE),
    re.compile(r"</?system>", re.IGNORECASE),
    re.compile(r"\b(curl|wget|bash\s+-c|rm\s+-rf)\b", re.IGNORECASE),
]


def _get_signing_key() -> bytes:
    secret = os.getenv("MCP_SIGNING_SECRET") or _RUNTIME_SECRET
    return secret.encode("utf-8")


def issue_token(subject: str, scope: str = "read", ttl_seconds: int = 300) -> str:
    """Issue a short-lived signed token (default TTL: 5 minutes, read-only scope)."""
    if ttl_seconds <= 0 or ttl_seconds > 900:
        raise ValueError("Token TTL must be between 1 and 900 seconds.")
    payload = {
        "sub": subject,
        "scope": scope,
        "iat": int(time.time()),
        "exp": int(time.time()) + ttl_seconds,
        "jti": secrets.token_hex(8),
    }
    raw = json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")
    b64_payload = base64.urlsafe_b64encode(raw).decode("ascii")
    sig = hmac.new(_get_signing_key(), b64_payload.encode("ascii"), hashlib.sha256).hexdigest()
    return f"{b64_payload}.{sig}"


def verify_token(token: str, required_scope: str = "read") -> dict[str, Any]:
    """Verify token signature, expiration, and required scope."""
    if not token or "." not in token:
        raise PermissionError("Missing or malformed authentication token.")

    b64_payload, provided_sig = token.split(".", 1)
    expected_sig = hmac.new(_get_signing_key(), b64_payload.encode("ascii"), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(provided_sig, expected_sig):
        raise PermissionError("Invalid token signature.")

    try:
        payload = json.loads(base64.urlsafe_b64decode(b64_payload.encode("ascii")).decode("utf-8"))
    except Exception as exc:
        raise PermissionError("Corrupted token payload.") from exc

    if int(time.time()) > int(payload.get("exp", 0)):
        raise PermissionError("Token has expired. Request a new short-lived token.")

    granted_scopes = set(str(payload.get("scope", "")).split(","))
    if required_scope not in granted_scopes and "propose_pr" not in granted_scopes:
        raise PermissionError(f"Insufficient scope: '{required_scope}' required.")
    if required_scope == "propose_pr" and "propose_pr" not in granted_scopes:
        raise PermissionError("Insufficient scope: 'propose_pr' required for PR proposals.")

    return payload


def sanitize_untrusted_text(text: str) -> dict[str, Any]:
    """Flag and neutralize suspected prompt-injection patterns in scan findings."""
    flagged = any(pattern.search(text) for pattern in INJECTION_PATTERNS)
    cleaned = text
    for pattern in INJECTION_PATTERNS:
        cleaned = pattern.sub("[REDACTED_SUSPECTED_INJECTION]", cleaned)
    return {
        "untrusted_content": cleaned,
        "injection_suspected": flagged,
    }


def log_audit_event(
    tool_name: str,
    subject: str,
    outcome: str,
    args_summary: dict[str, Any],
    audit_path: Path | None = None,
) -> None:
    """Record every MCP tool call to an append-only JSONL audit log."""
    target = audit_path or Path(os.getenv("MCP_AUDIT_LOG", "artifacts/mcp_audit.jsonl"))
    target.parent.mkdir(parents=True, exist_ok=True)
    entry = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "tool": tool_name,
        "subject": subject,
        "outcome": outcome,
        "args": args_summary,
    }
    with target.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(entry) + "\n")


class HumanApprovalGate:
    """Stores pending human-in-the-loop approval challenges for mutating actions."""

    def __init__(self) -> None:
        self._pending: dict[str, dict[str, Any]] = {}

    def create_challenge(self, control_id: str, branch_name: str, ttl_seconds: int = 300) -> str:
        code = f"APPROVE-{secrets.token_hex(4).upper()}"
        self._pending[code] = {
            "control_id": control_id,
            "branch_name": branch_name,
            "exp": int(time.time()) + ttl_seconds,
        }
        return code

    def consume_approval(self, code: str, control_id: str, branch_name: str) -> bool:
        record = self._pending.get(code)
        if not record:
            return False
        if int(time.time()) > record["exp"]:
            self._pending.pop(code, None)
            return False
        if record["control_id"] != control_id or record["branch_name"] != branch_name:
            return False
        self._pending.pop(code, None)
        return True
