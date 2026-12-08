"""Authenticated Broker-Worker IPC protocol v1 for Actentra Mode B."""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import struct
import time
from dataclasses import dataclass, field
from typing import IO, Any, Literal

from actentra_core.canonicalize import canonicalize_json, canonicalize_unicode

IPC_PROTOCOL_VERSION = "1"
MAX_IPC_MESSAGE_BYTES = 2 * 1024 * 1024  # 2 MiB
DEFAULT_IPC_TTL_SECONDS = 60.0

IPCOutcomeStatus = Literal["success", "failure", "unknown"]
_VALID_IPC_OUTCOMES: frozenset[str] = frozenset({"success", "failure", "unknown"})


class IPCError(RuntimeError):
    """Base error for Broker-Worker IPC failures."""


class IPCAuthError(PermissionError):
    """Raised when IPC authentication, MAC verification, or replay checks fail."""


class IPCValidationError(ValueError):
    """Raised when an IPC message fails schema, version, or size validation."""


def generate_ipc_secret() -> bytes:
    """Generate a fresh 256-bit ephemeral per-worker HMAC key."""
    return os.urandom(32)


def generate_ipc_nonce() -> str:
    """Generate a 128-bit hex nonce for IPC replay protection."""
    return os.urandom(16).hex()


def compute_ipc_mac(key: bytes, payload: dict[str, Any]) -> str:
    """Compute HMAC-SHA256 over the canonical JSON payload (excluding ``mac``)."""
    if not isinstance(key, (bytes, bytearray)) or len(key) < 16:
        raise IPCAuthError("IPC HMAC key must be at least 16 bytes")
    clean_payload = {k: v for k, v in payload.items() if k != "mac"}
    msg = canonicalize_json(clean_payload).encode("utf-8")
    digest = hmac.new(bytes(key), msg, hashlib.sha256).hexdigest()
    return f"hmac-sha256:{digest}"


def verify_ipc_mac(key: bytes, payload: dict[str, Any], expected_mac: str) -> None:
    """Verify HMAC-SHA256 in constant time; raise IPCAuthError on mismatch."""
    if not isinstance(expected_mac, str) or not expected_mac.startswith("hmac-sha256:"):
        raise IPCAuthError("Missing or malformed IPC MAC")
    computed = compute_ipc_mac(key, payload)
    if not hmac.compare_digest(computed, expected_mac):
        raise IPCAuthError("IPC MAC verification failed")


@dataclass(frozen=True, slots=True)
class WorkerExecutionRequest:
    """Broker-authorized, authenticated request dispatched to an Isolated Worker."""

    request_id: str
    worker_id: str
    broker_id: str
    claim_id: str
    crossing_id: str
    session_id: str
    canonical_hash: str
    approval_context_hash: str
    envelope: dict[str, Any]
    decision: dict[str, Any]
    allowed_tools: tuple[str, ...]
    issued_at: float
    expires_at: float
    nonce: str
    scoped_secrets: dict[str, str] = field(default_factory=dict)
    security_context: dict[str, Any] = field(default_factory=dict)
    protocol_version: str = IPC_PROTOCOL_VERSION
    mac: str = ""

    def unsigned_dict(self) -> dict[str, Any]:
        return {
            "protocol_version": self.protocol_version,
            "request_id": self.request_id,
            "worker_id": self.worker_id,
            "broker_id": self.broker_id,
            "claim_id": self.claim_id,
            "crossing_id": self.crossing_id,
            "session_id": self.session_id,
            "canonical_hash": self.canonical_hash,
            "approval_context_hash": self.approval_context_hash,
            "envelope": self.envelope,
            "decision": self.decision,
            "allowed_tools": list(self.allowed_tools),
            "scoped_secrets": dict(self.scoped_secrets),
            "security_context": dict(self.security_context),
            "issued_at": self.issued_at,
            "expires_at": self.expires_at,
            "nonce": self.nonce,
        }

    def signed_dict(self, key: bytes) -> dict[str, Any]:
        d = self.unsigned_dict()
        d["mac"] = compute_ipc_mac(key, d)
        return d


@dataclass(frozen=True, slots=True)
class WorkerExecutionResponse:
    """Authenticated execution result returned by an Isolated Worker to the Broker."""

    request_id: str
    worker_id: str
    broker_id: str
    claim_id: str
    crossing_id: str
    canonical_hash: str
    outcome_status: IPCOutcomeStatus
    result: Any = None
    error: str | None = None
    error_type: str | None = None
    evidence: dict[str, Any] = field(default_factory=dict)
    completed_at: float = 0.0
    protocol_version: str = IPC_PROTOCOL_VERSION
    mac: str = ""

    def unsigned_dict(self) -> dict[str, Any]:
        return {
            "protocol_version": self.protocol_version,
            "request_id": self.request_id,
            "worker_id": self.worker_id,
            "broker_id": self.broker_id,
            "claim_id": self.claim_id,
            "crossing_id": self.crossing_id,
            "canonical_hash": self.canonical_hash,
            "outcome_status": self.outcome_status,
            "result": self.result,
            "error": self.error,
            "error_type": self.error_type,
            "evidence": dict(self.evidence),
            "completed_at": self.completed_at,
        }

    def signed_dict(self, key: bytes) -> dict[str, Any]:
        d = self.unsigned_dict()
        d["mac"] = compute_ipc_mac(key, d)
        return d


def validate_and_decode_worker_request(
    raw: dict[str, Any],
    *,
    key: bytes,
    expected_worker_id: str,
    expected_broker_id: str,
    seen_nonces: set[str] | None = None,
    now: float | None = None,
) -> WorkerExecutionRequest:
    """Verify MAC, version, identity, expiry, and replay nonce of a WorkerExecutionRequest."""
    if not isinstance(raw, dict):
        raise IPCValidationError("IPC request must be a JSON object")
    if raw.get("protocol_version") != IPC_PROTOCOL_VERSION:
        raise IPCValidationError(
            f"Unsupported IPC protocol_version: {raw.get('protocol_version')!r}"
        )

    mac = raw.get("mac")
    if not isinstance(mac, str):
        raise IPCAuthError("Missing IPC request MAC")
    verify_ipc_mac(key, raw, mac)

    required_str_fields = (
        "request_id",
        "worker_id",
        "broker_id",
        "claim_id",
        "crossing_id",
        "session_id",
        "canonical_hash",
        "approval_context_hash",
        "nonce",
    )
    for fname in required_str_fields:
        val = raw.get(fname)
        if not isinstance(val, str) or not canonicalize_unicode(val).strip():
            raise IPCValidationError(f"Missing or invalid string field '{fname}'")

    if raw["worker_id"] != expected_worker_id:
        raise IPCAuthError(
            f"Worker ID mismatch: expected {expected_worker_id!r}, got {raw['worker_id']!r}"
        )
    if raw["broker_id"] != expected_broker_id:
        raise IPCAuthError(
            f"Broker ID mismatch: expected {expected_broker_id!r}, got {raw['broker_id']!r}"
        )

    issued_at = raw.get("issued_at")
    expires_at = raw.get("expires_at")
    if not isinstance(issued_at, (int, float)) or not isinstance(expires_at, (int, float)):
        raise IPCValidationError("issued_at and expires_at must be numbers")
    cur_now = now if now is not None else time.time()
    if cur_now >= float(expires_at):
        raise IPCAuthError("IPC request has expired")

    nonce = raw["nonce"]
    if seen_nonces is not None:
        if nonce in seen_nonces:
            raise IPCAuthError(f"Replayed IPC request nonce: {nonce!r}")
        seen_nonces.add(nonce)

    env = raw.get("envelope")
    dec = raw.get("decision")
    allowed = raw.get("allowed_tools")
    secrets_map = raw.get("scoped_secrets", {})
    sec_ctx = raw.get("security_context", {})
    if not isinstance(env, dict) or not isinstance(dec, dict):
        raise IPCValidationError("envelope and decision must be objects")
    if not isinstance(allowed, list) or not all(isinstance(t, str) for t in allowed):
        raise IPCValidationError("allowed_tools must be a list of strings")
    if not isinstance(secrets_map, dict) or not all(
        isinstance(k, str) and isinstance(v, str) for k, v in secrets_map.items()
    ):
        raise IPCValidationError("scoped_secrets must be a string-to-string mapping")
    if not isinstance(sec_ctx, dict):
        raise IPCValidationError("security_context must be an object")

    return WorkerExecutionRequest(
        protocol_version=IPC_PROTOCOL_VERSION,
        request_id=raw["request_id"],
        worker_id=raw["worker_id"],
        broker_id=raw["broker_id"],
        claim_id=raw["claim_id"],
        crossing_id=raw["crossing_id"],
        session_id=raw["session_id"],
        canonical_hash=raw["canonical_hash"],
        approval_context_hash=raw["approval_context_hash"],
        envelope=env,
        decision=dec,
        allowed_tools=tuple(allowed),
        scoped_secrets=dict(secrets_map),
        security_context=dict(sec_ctx),
        issued_at=float(issued_at),
        expires_at=float(expires_at),
        nonce=nonce,
        mac=mac,
    )


def validate_and_decode_worker_response(
    raw: dict[str, Any],
    *,
    key: bytes,
    expected_request_id: str,
    expected_worker_id: str,
    expected_broker_id: str,
    expected_claim_id: str,
    expected_canonical_hash: str,
) -> WorkerExecutionResponse:
    """Verify MAC and exact request/worker/claim/hash binding of a WorkerExecutionResponse."""
    if not isinstance(raw, dict):
        raise IPCValidationError("IPC response must be a JSON object")
    if raw.get("protocol_version") != IPC_PROTOCOL_VERSION:
        raise IPCValidationError(
            f"Unsupported IPC protocol_version: {raw.get('protocol_version')!r}"
        )

    mac = raw.get("mac")
    if not isinstance(mac, str):
        raise IPCAuthError("Missing IPC response MAC")
    verify_ipc_mac(key, raw, mac)

    if raw.get("request_id") != expected_request_id:
        raise IPCAuthError("IPC response request_id mismatch")
    if raw.get("worker_id") != expected_worker_id:
        raise IPCAuthError("IPC response worker_id mismatch")
    if raw.get("broker_id") != expected_broker_id:
        raise IPCAuthError("IPC response broker_id mismatch")
    if raw.get("claim_id") != expected_claim_id:
        raise IPCAuthError("IPC response claim_id mismatch")
    if raw.get("canonical_hash") != expected_canonical_hash:
        raise IPCAuthError("IPC response canonical_hash mismatch")

    raw_status = raw.get("outcome_status")
    if raw_status not in _VALID_IPC_OUTCOMES:
        raise IPCValidationError(f"Invalid IPC outcome_status: {raw_status!r}")
    outcome_status: IPCOutcomeStatus = (
        "success"
        if raw_status == "success"
        else "failure"
        if raw_status == "failure"
        else "unknown"
    )

    crossing_id = raw.get("crossing_id")
    if not isinstance(crossing_id, str) or not crossing_id.strip():
        raise IPCValidationError("Invalid crossing_id in IPC response")

    evidence = raw.get("evidence", {})
    if not isinstance(evidence, dict):
        raise IPCValidationError("IPC response evidence must be an object")

    completed_at = raw.get("completed_at", 0.0)
    if not isinstance(completed_at, (int, float)):
        raise IPCValidationError("IPC response completed_at must be numeric")

    return WorkerExecutionResponse(
        protocol_version=IPC_PROTOCOL_VERSION,
        request_id=raw["request_id"],
        worker_id=raw["worker_id"],
        broker_id=raw["broker_id"],
        claim_id=raw["claim_id"],
        crossing_id=crossing_id,
        canonical_hash=raw["canonical_hash"],
        outcome_status=outcome_status,
        result=raw.get("result"),
        error=raw.get("error") if isinstance(raw.get("error"), str) else None,
        error_type=raw.get("error_type") if isinstance(raw.get("error_type"), str) else None,
        evidence=dict(evidence),
        completed_at=float(completed_at),
        mac=mac,
    )


def write_framed_message(stream: IO[bytes], payload: dict[str, Any]) -> None:
    """Write a length-prefixed canonical JSON message (max 2 MiB) to a byte stream."""
    encoded = canonicalize_json(payload).encode("utf-8")
    if len(encoded) > MAX_IPC_MESSAGE_BYTES:
        raise IPCValidationError(
            f"IPC message exceeds {MAX_IPC_MESSAGE_BYTES} byte limit ({len(encoded)} bytes)"
        )
    header = struct.pack(">I", len(encoded))
    stream.write(header + encoded)
    stream.flush()


def read_framed_message(stream: IO[bytes]) -> dict[str, Any]:
    """Read and validate a length-prefixed JSON message from a byte stream."""
    header = stream.read(4)
    if not header or len(header) < 4:
        raise IPCError("IPC stream closed before message header")
    (length,) = struct.unpack(">I", header)
    if length == 0 or length > MAX_IPC_MESSAGE_BYTES:
        raise IPCValidationError(
            f"Invalid IPC frame length {length} (max {MAX_IPC_MESSAGE_BYTES})"
        )
    body = b""
    while len(body) < length:
        chunk = stream.read(length - len(body))
        if not chunk:
            raise IPCError("IPC stream truncated mid-frame")
        body += chunk
    try:
        decoded = json.loads(body.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise IPCValidationError(f"Malformed JSON in IPC frame: {exc}") from exc
    if not isinstance(decoded, dict):
        raise IPCValidationError("IPC frame payload must be a JSON object")
    return decoded
