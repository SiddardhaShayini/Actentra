"""Isolated worker process runner for Actentra Mode B (``python -m actentra_gateway.worker``).

The worker possesses NO policy authority, NO ReceiptStore access, and NO full
SecretsBroker store. It accepts only HMAC-authenticated, unexpired, non-replayed
``WorkerExecutionRequest`` payloads from the Broker, verifies hashes and tool
capabilities, runs registered first-party scoped executors, and returns a signed
``WorkerExecutionResponse``.
"""

from __future__ import annotations

import argparse
import os
import sys
import time
from pathlib import Path
from typing import Any, Literal

from actentra.secrets import SecretsBroker
from actentra_core.envelope import (
    ActionEnvelope,
    ActionSpec,
    AgentInfo,
    IntentInfo,
    ProvenanceItem,
    compute_action_hash,
    compute_approval_context_hash,
)
from actentra_core.ipc import (
    IPCAuthError,
    IPCError,
    IPCOutcomeStatus,
    IPCValidationError,
    WorkerExecutionRequest,
    WorkerExecutionResponse,
    read_framed_message,
    validate_and_decode_worker_request,
    write_framed_message,
)
from actentra_core.provenance import compute_provenance_digest
from actentra_core.verdict import Decision, Verdict
from actentra_executors.fs import ExecutorError, LocalFSExecutor
from actentra_executors.http import ScopedHTTPExecutor
from actentra_executors.sqlite import ScopedSQLiteExecutor


def _reconstruct_envelope(raw: dict[str, Any]) -> ActionEnvelope:
    agent_raw = raw.get("agent") or {}
    action_raw = raw.get("action") or {}
    intent_raw = raw.get("intent")
    prov_raw = raw.get("provenance") or []

    prov_tuple = tuple(
        ProvenanceItem(
            source=str(p["source"]),
            trust=p["trust"],
            origin_type=str(p.get("origin_type", "unknown")),
            content_digest=p.get("content_digest"),
            verified=bool(p.get("verified", False)),
            issuer=p.get("issuer"),
            parent_ids=tuple(str(pid) for pid in p.get("parent_ids", ())),
            transformation=p.get("transformation"),
            item_id=p.get("item_id"),
            provenance_version=str(p.get("provenance_version", "1")),
        )
        for p in prov_raw
        if isinstance(p, dict) and "source" in p and "trust" in p
    )
    intent_obj: IntentInfo | None = None
    if isinstance(intent_raw, dict) and "user_goal" in intent_raw:
        raw_decl = intent_raw.get("declared_by", "agent")
        decl_val: Literal["human", "agent", "system"] = (
            "human" if raw_decl == "human" else "system" if raw_decl == "system" else "agent"
        )
        intent_obj = IntentInfo(user_goal=str(intent_raw["user_goal"]), declared_by=decl_val)

    action = ActionSpec(
        tool=str(action_raw["tool"]),
        verb=str(action_raw["verb"]),
        resource=str(action_raw["resource"]),
        params=dict(action_raw.get("params") or {}),
        idempotency_key=action_raw.get("idempotency_key"),
    )
    return ActionEnvelope(
        envelope_version=str(raw["envelope_version"]),
        crossing_id=str(raw["crossing_id"]),
        session_id=str(raw["session_id"]),
        agent=AgentInfo(
            id=str(agent_raw["id"]),
            framework=str(agent_raw.get("framework", "custom")),
            model=str(agent_raw.get("model", "unknown")),
        ),
        action=action,
        canonical_hash=str(raw["canonical_hash"]),
        ts=str(raw["ts"]),
        intent=intent_obj,
        provenance=prov_tuple,
        tenant_id=str(raw.get("tenant_id") or "default"),
    )


def _reconstruct_decision(raw: dict[str, Any]) -> Decision:
    verdict = Verdict(str(raw["verdict"]))
    would = Verdict(str(raw["would_verdict"])) if raw.get("would_verdict") else None
    return Decision(
        verdict=verdict,
        rule_id=str(raw["rule_id"]),
        reason=str(raw["reason"]),
        policy_version=str(raw["policy_version"]),
        canonical_hash=str(raw["canonical_hash"]),
        risk_tags=tuple(str(t) for t in raw.get("risk_tags", ())),
        constraints=dict(raw.get("constraints") or {}),
        shadow=bool(raw.get("shadow", False)),
        would_verdict=would,
    )


class WorkerRuntime:
    """In-worker execution dispatcher enforcing local capability and hash checks."""

    def __init__(
        self,
        *,
        worker_id: str,
        broker_id: str,
        ipc_key: bytes,
        allowed_tools: tuple[str, ...],
        workspace_root: Path | None = None,
        sqlite_db_path: Path | None = None,
        allow_network: bool = False,
        allowed_hosts: tuple[str, ...] = (),
        allow_private_ips: bool = False,
    ) -> None:
        self._worker_id = worker_id
        self._broker_id = broker_id
        self._ipc_key = ipc_key
        self._allowed_tools = frozenset(t.strip().lower() for t in allowed_tools)
        self._workspace_root = workspace_root
        self._sqlite_db_path = sqlite_db_path
        self._allow_network = allow_network
        self._allowed_hosts = list(allowed_hosts) if allowed_hosts else None
        self._allow_private_ips = allow_private_ips
        self._seen_nonces: set[str] = set()

    def handle_request_dict(self, raw: dict[str, Any]) -> dict[str, Any]:
        req: WorkerExecutionRequest = validate_and_decode_worker_request(
            raw,
            key=self._ipc_key,
            expected_worker_id=self._worker_id,
            expected_broker_id=self._broker_id,
            seen_nonces=self._seen_nonces,
        )

        envelope = _reconstruct_envelope(req.envelope)
        decision = _reconstruct_decision(req.decision)

        # Verify action and approval-context integrity before executing
        recomputed_action_hash = compute_action_hash(
            envelope_version=envelope.envelope_version,
            session_id=envelope.session_id,
            agent_id=envelope.agent.id,
            action=envelope.action,
        )
        if (
            recomputed_action_hash != req.canonical_hash
            or envelope.canonical_hash != req.canonical_hash
        ):
            raise IPCAuthError("Worker rejected request: canonical_hash integrity mismatch")

        sec_ctx = req.security_context
        recomputed_ctx_hash = compute_approval_context_hash(
            envelope=envelope,
            policy_version=decision.policy_version,
            authenticated_principal_id=sec_ctx.get("authenticated_principal_id"),
            effective_principal_id=sec_ctx.get("effective_principal_id"),
            initiating_principal_id=sec_ctx.get("initiating_principal_id"),
            delegating_principal_id=sec_ctx.get("delegating_principal_id"),
            delegation_grant_id=sec_ctx.get("delegation_grant_id"),
            tenant_id=sec_ctx.get("tenant_id", envelope.tenant_id),
        )
        if recomputed_ctx_hash != req.approval_context_hash:
            raise IPCAuthError("Worker rejected request: approval_context_hash mismatch")

        if sec_ctx:
            if (
                "tenant_id" in sec_ctx
                and sec_ctx["tenant_id"] != envelope.tenant_id
            ):
                raise IPCAuthError("Worker rejected request: tenant_id mismatch")
            if (
                "max_taint" in sec_ctx
                and sec_ctx["max_taint"] != envelope.max_taint
            ):
                raise IPCAuthError("Worker rejected request: max_taint mismatch")
            if (
                "provenance_digest" in sec_ctx
                and sec_ctx["provenance_digest"] != compute_provenance_digest(envelope.provenance)
            ):
                raise IPCAuthError("Worker rejected request: provenance_digest mismatch")

        if not decision.verdict.permits_execution:
            raise IPCAuthError("Worker rejected request: decision does not permit execution")

        tool = envelope.action.tool.strip().lower()
        if tool not in self._allowed_tools or tool not in {t.lower() for t in req.allowed_tools}:
            raise IPCValidationError(f"Tool '{tool}' is outside worker capability profile")

        scoped_broker = SecretsBroker(initial=req.scoped_secrets) if req.scoped_secrets else None

        outcome_status: IPCOutcomeStatus = "success"
        result_val: Any = None
        err_msg: str | None = None
        err_type: str | None = None

        try:
            if tool.startswith("fs."):
                if self._workspace_root is None:
                    raise ExecutorError("Worker has no configured workspace_root for fs.*")
                fs_exec = LocalFSExecutor(self._workspace_root)
                result_val = fs_exec.execute(envelope, decision)
            elif tool == "sql.execute":
                if self._sqlite_db_path is None:
                    raise ExecutorError("Worker has no configured sqlite_db_path for sql.execute")
                sql_exec = ScopedSQLiteExecutor(self._sqlite_db_path)
                result_val = sql_exec.execute(envelope, decision)
            elif tool.startswith(("http.", "net.http", "webhook.")):
                if not self._allow_network:
                    raise ExecutorError("Worker network capability is disabled")
                http_exec = ScopedHTTPExecutor(
                    allowed_hosts=self._allowed_hosts,
                    allow_private_ips=self._allow_private_ips,
                    secrets_broker=scoped_broker,
                )
                result_val = http_exec.execute(envelope, decision)
                if (
                    isinstance(result_val, dict)
                    and result_val.get("outcome_status") == "failure"
                ):
                    outcome_status = "failure"
                    err_msg = (
                        f"HTTP {result_val.get('status_code')}: "
                        f"{result_val.get('error', 'HTTP error')}"
                    )
                    err_type = "HTTPResponseError"
            else:
                raise IPCValidationError(f"Unsupported worker tool: {tool!r}")
        except Exception as exc:
            is_indet = getattr(exc, "is_indeterminate_outcome", False) is True
            outcome_status = "unknown" if is_indet else "failure"
            err_type = type(exc).__name__
            raw_err = str(exc)
            err_msg = scoped_broker.redact(raw_err) if scoped_broker is not None else raw_err

        if scoped_broker is not None and isinstance(err_msg, str):
            err_msg = scoped_broker.redact(err_msg)

        resp = WorkerExecutionResponse(
            request_id=req.request_id,
            worker_id=self._worker_id,
            broker_id=self._broker_id,
            claim_id=req.claim_id,
            crossing_id=req.crossing_id,
            canonical_hash=req.canonical_hash,
            outcome_status=outcome_status,
            result=result_val,
            error=err_msg,
            error_type=err_type,
            evidence={"worker_pid": os.getpid(), "tool": tool},
            completed_at=time.time(),
        )
        return resp.signed_dict(self._ipc_key)


def _parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Actentra isolated execution worker")
    parser.add_argument("--worker-id", required=True)
    parser.add_argument("--broker-id", required=True)
    parser.add_argument("--allowed-tools", required=True, help="Comma-separated allowed tools")
    parser.add_argument("--workspace-root", default=None)
    parser.add_argument("--sqlite-db", default=None)
    parser.add_argument("--allow-network", action="store_true")
    parser.add_argument("--allowed-hosts", default="")
    parser.add_argument("--allow-private-ips", action="store_true")
    parser.add_argument("--max-requests", type=int, default=1)
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = _parse_args(argv)
    # Retrieve ephemeral IPC key from environment and purge immediately
    key_hex = os.environ.pop("ACTENTRA_WORKER_IPC_KEY", "")
    if not key_hex:
        sys.stderr.write("ACTENTRA_WORKER_IPC_KEY missing; failing closed\n")
        return 2
    ipc_key = bytes.fromhex(key_hex)

    allowed_tools = tuple(t.strip() for t in args.allowed_tools.split(",") if t.strip())
    allowed_hosts = tuple(h.strip() for h in args.allowed_hosts.split(",") if h.strip())
    runtime = WorkerRuntime(
        worker_id=args.worker_id,
        broker_id=args.broker_id,
        ipc_key=ipc_key,
        allowed_tools=allowed_tools,
        workspace_root=Path(args.workspace_root) if args.workspace_root else None,
        sqlite_db_path=Path(args.sqlite_db) if args.sqlite_db else None,
        allow_network=bool(args.allow_network),
        allowed_hosts=allowed_hosts,
        allow_private_ips=bool(args.allow_private_ips),
    )

    handled = 0
    while handled < max(1, int(args.max_requests)):
        try:
            raw_req = read_framed_message(sys.stdin.buffer)
        except IPCError:
            break
        try:
            signed_resp = runtime.handle_request_dict(raw_req)
            write_framed_message(sys.stdout.buffer, signed_resp)
        except (IPCAuthError, IPCValidationError, IPCError) as exc:
            sys.stderr.write(f"Worker IPC security rejection: {exc}\n")
            sys.stderr.flush()
            return 3
        handled += 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
