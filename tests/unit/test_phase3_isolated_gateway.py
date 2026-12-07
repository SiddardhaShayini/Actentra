"""Phase 3 adversarial tests: Broker-Worker trust, IPC, OS isolation, credentials, recovery."""

from __future__ import annotations

import io
import os
import socket
import sqlite3
import subprocess
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import pytest

from actentra import Boundary
from actentra.secrets import SecretsBroker
from actentra_core.claims import ExecutionClaimError
from actentra_core.envelope import ProvenanceItem, build_envelope, compute_approval_context_hash
from actentra_core.identity import CallerContext, PrincipalType
from actentra_core.ipc import (
    IPCAuthError,
    IPCError,
    IPCValidationError,
    WorkerExecutionRequest,
    WorkerExecutionResponse,
    generate_ipc_nonce,
    generate_ipc_secret,
    read_framed_message,
    validate_and_decode_worker_request,
    validate_and_decode_worker_response,
    write_framed_message,
)
from actentra_core.policy import load_policy_yaml
from actentra_core.receipts import ReceiptStore, verify_log
from actentra_executors.sqlite import ScopedSQLiteExecutor
from actentra_gateway.broker import ExecutionBroker
from actentra_gateway.http_service import create_gateway_server
from actentra_gateway.isolation import (
    LinuxNamespaceSandbox,
    MacOSSeatbeltSandbox,
    SandboxedProcess,
    SandboxViolationError,
    Tier2MicroVMSandbox,
    Win32AppContainerSandbox,
    Win32RestrictedSandbox,
    WorkerCapabilityProfile,
    check_tier2_availability,
    get_current_integrity_rid,
    protect_control_directory,
    select_tier1_sandbox,
)
from actentra_gateway.services import AppServices
from actentra_gateway.worker import WorkerRuntime

_BROKER_POLICY_TEMPLATE = """
version: 1
defaults: {{ verdict: deny }}
rules:
  - id: allow-fs-read
    match: {{ tool: "fs.read", verb: "read", resource: "path:{work}/**" }}
    verdict: allow
  - id: allow-fs-write-verified
    match: {{ tool: "fs.write", verb: "write", resource: "path:{work}/**" }}
    verdict: allow
    constraints:
      require_postcondition: true
      postcondition: digest_match
  - id: allow-sql-select
    match: {{ tool: "sql.execute", verb: "read" }}
    verdict: allow
    constraints:
      read_only: true
  - id: allow-http-secret
    match: {{ tool: "http.get", verb: "network", resource: "http://127.0.0.1:*/**" }}
    verdict: allow
    constraints:
      allow_private_ips: true
      secret_headers:
        Authorization: "Bearer secret:API_KEY"
  - id: ask-delete
    match: {{ tool: "fs.delete", verb: "delete", resource: "path:{work}/**" }}
    verdict: ask
"""


def _agent_ctx() -> CallerContext:
    return CallerContext(
        principal_type=PrincipalType.AUTHENTICATED_AGENT,
        principal_id="agent-1",
        authenticated=True,
        trust_domain="remote",
        scopes=("crossings:propose", "crossings:execute"),
        allowed_agents=("agent-1",),
    )


# ---------------------------------------------------------------------------
# 1. Authenticated IPC Protocol Tests
# ---------------------------------------------------------------------------


def test_ipc_auth_replay_expiry_tamper_and_oversize(tmp_path: Path) -> None:
    key = generate_ipc_secret()
    env = build_envelope(
        tool="fs.read",
        verb="read",
        resource=f"path:{(tmp_path / 'a.txt').as_posix()}",
        params={"path": str(tmp_path / "a.txt")},
        session_id="s1",
        agent_id="agent-1",
    )
    ctx_hash = compute_approval_context_hash(envelope=env, policy_version="1")
    now = time.time()
    req = WorkerExecutionRequest(
        request_id="req-1",
        worker_id="worker-1",
        broker_id="broker-1",
        claim_id="claim-1",
        crossing_id=env.crossing_id,
        session_id="s1",
        canonical_hash=env.canonical_hash,
        approval_context_hash=ctx_hash,
        envelope=env.to_dict(),
        decision={
            "verdict": "allow",
            "rule_id": "allow-fs-read",
            "reason": "ok",
            "policy_version": "1",
            "canonical_hash": env.canonical_hash,
        },
        allowed_tools=("fs.read",),
        issued_at=now,
        expires_at=now + 30.0,
        nonce=generate_ipc_nonce(),
    )
    signed = req.signed_dict(key)
    seen: set[str] = set()

    # Valid decode succeeds
    decoded = validate_and_decode_worker_request(
        signed,
        key=key,
        expected_worker_id="worker-1",
        expected_broker_id="broker-1",
        seen_nonces=seen,
        now=now,
    )
    assert decoded.request_id == "req-1"

    # Replay rejected
    with pytest.raises(IPCAuthError, match="Replayed"):
        validate_and_decode_worker_request(
            signed,
            key=key,
            expected_worker_id="worker-1",
            expected_broker_id="broker-1",
            seen_nonces=seen,
            now=now,
        )

    # Tampered payload rejected
    tampered = dict(signed)
    tampered["claim_id"] = "claim-evil"
    with pytest.raises(IPCAuthError, match="MAC"):
        validate_and_decode_worker_request(
            tampered,
            key=key,
            expected_worker_id="worker-1",
            expected_broker_id="broker-1",
        )

    # Wrong key / wrong worker / expired / unsupported version rejected
    with pytest.raises(IPCAuthError):
        validate_and_decode_worker_request(
            signed,
            key=generate_ipc_secret(),
            expected_worker_id="worker-1",
            expected_broker_id="broker-1",
        )
    with pytest.raises(IPCAuthError, match="Worker ID"):
        validate_and_decode_worker_request(
            signed,
            key=key,
            expected_worker_id="worker-other",
            expected_broker_id="broker-1",
        )
    with pytest.raises(IPCAuthError, match="expired"):
        validate_and_decode_worker_request(
            signed,
            key=key,
            expected_worker_id="worker-1",
            expected_broker_id="broker-1",
            now=now + 120.0,
        )
    with pytest.raises(IPCValidationError, match="protocol_version"):
        validate_and_decode_worker_request(
            {**signed, "protocol_version": "99"},
            key=key,
            expected_worker_id="worker-1",
            expected_broker_id="broker-1",
        )

    # WorkerExecutionResponse mismatch checks
    resp = WorkerExecutionResponse(
        request_id="req-1",
        worker_id="worker-1",
        broker_id="broker-1",
        claim_id="claim-1",
        crossing_id=env.crossing_id,
        canonical_hash=env.canonical_hash,
        outcome_status="success",
        result={"ok": True},
        completed_at=now,
    )
    signed_resp = resp.signed_dict(key)
    with pytest.raises(IPCAuthError, match="claim_id"):
        validate_and_decode_worker_response(
            signed_resp,
            key=key,
            expected_request_id="req-1",
            expected_worker_id="worker-1",
            expected_broker_id="broker-1",
            expected_claim_id="claim-different",
            expected_canonical_hash=env.canonical_hash,
        )

    # Oversized & truncated frame checks
    buf = io.BytesIO()
    with pytest.raises(IPCValidationError, match="exceeds"):
        write_framed_message(buf, {"blob": "x" * (2 * 1024 * 1024 + 100)})
    with pytest.raises(IPCError):
        read_framed_message(io.BytesIO(b"\x00\x00\x00\x10short"))


def test_worker_runtime_rejects_mismatched_hashes_and_disallowed_tools(tmp_path: Path) -> None:
    key = generate_ipc_secret()
    ws = tmp_path / "ws"
    ws.mkdir()
    target = ws / "ok.txt"
    target.write_text("hi", encoding="utf-8")
    env = build_envelope(
        tool="fs.read",
        verb="read",
        resource=f"path:{target.as_posix()}",
        params={"path": str(target)},
        session_id="s1",
        agent_id="agent-1",
    )
    compute_approval_context_hash(envelope=env, policy_version="1")
    rt = WorkerRuntime(
        worker_id="w1",
        broker_id="b1",
        ipc_key=key,
        allowed_tools=("fs.read",),
        workspace_root=ws,
    )

    # Mismatched approval_context_hash inside signed request -> Worker rejects
    req_bad_ctx = WorkerExecutionRequest(
        request_id="r1",
        worker_id="w1",
        broker_id="b1",
        claim_id="c1",
        crossing_id=env.crossing_id,
        session_id="s1",
        canonical_hash=env.canonical_hash,
        approval_context_hash="sha256:" + ("0" * 64),
        envelope=env.to_dict(),
        decision={
            "verdict": "allow",
            "rule_id": "allow-fs-read",
            "reason": "ok",
            "policy_version": "1",
            "canonical_hash": env.canonical_hash,
        },
        allowed_tools=("fs.read",),
        issued_at=time.time(),
        expires_at=time.time() + 30.0,
        nonce=generate_ipc_nonce(),
    ).signed_dict(key)
    with pytest.raises(IPCAuthError, match="approval_context_hash"):
        rt.handle_request_dict(req_bad_ctx)

    # Disallowed tool outside worker capability profile -> Worker rejects
    env_write = build_envelope(
        tool="fs.write",
        verb="write",
        resource=f"path:{target.as_posix()}",
        params={"path": str(target), "content": "x"},
        session_id="s1",
        agent_id="agent-1",
    )
    req_bad_tool = WorkerExecutionRequest(
        request_id="r2",
        worker_id="w1",
        broker_id="b1",
        claim_id="c2",
        crossing_id=env_write.crossing_id,
        session_id="s1",
        canonical_hash=env_write.canonical_hash,
        approval_context_hash=compute_approval_context_hash(
            envelope=env_write, policy_version="1"
        ),
        envelope=env_write.to_dict(),
        decision={
            "verdict": "allow",
            "rule_id": "allow-write",
            "reason": "ok",
            "policy_version": "1",
            "canonical_hash": env_write.canonical_hash,
        },
        allowed_tools=("fs.write",),
        issued_at=time.time(),
        expires_at=time.time() + 30.0,
        nonce=generate_ipc_nonce(),
    ).signed_dict(key)
    with pytest.raises(IPCValidationError, match="capability profile"):
        rt.handle_request_dict(req_bad_tool)


# ---------------------------------------------------------------------------
# 2. ExecutionBroker End-to-End Isolation, Claims, Credentials, Recovery
# ---------------------------------------------------------------------------


def test_broker_end_to_end_fs_sqlite_and_fail_closed_gates(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    ctrl_dir = tmp_path / "ctrl"
    ctrl_dir.mkdir()
    ws = tmp_path / "work"
    ws.mkdir()
    db_file = ws / "app.db"
    conn = sqlite3.connect(db_file)
    conn.execute("CREATE TABLE items (id INTEGER PRIMARY KEY, name TEXT);")
    conn.execute("INSERT INTO items VALUES (1, 'alpha');")
    conn.commit()
    conn.close()

    policy = load_policy_yaml(_BROKER_POLICY_TEMPLATE.format(work=ws.as_posix()))
    store = ReceiptStore(ctrl_dir / "receipts.db")
    boundary = Boundary(policy=policy, receipt_store=store)
    svc = AppServices(boundary)
    broker = ExecutionBroker(
        svc,
        control_dir=ctrl_dir,
        workspace_root=ws,
        sqlite_db_path=db_file,
        default_timeout_seconds=10.0,
    )
    ctx = _agent_ctx()

    # 1. Verified fs.write runs in isolated worker subprocess and passes Broker postcondition check
    target_file = ws / "hello.txt"
    write_resp = broker.execute_gateway_request(
        {
            "protocol_version": "1",
            "request_id": "req-w-1",
            "session_id": "s-iso",
            "execute": True,
            "adapter": {"id": "py:test", "version": "1.0", "source_protocol": "gateway_v1"},
            "agent": {"id": "agent-1"},
            "action": {
                "tool": "fs.write",
                "verb": "write",
                "resource": f"path:{target_file.as_posix()}",
                "params": {"path": str(target_file), "content": "isolated-content"},
            },
        },
        caller_context=ctx,
    )
    assert write_resp["status"] == "success", (
        f"error={write_resp.get('error')!r}; "
        f"outcome_error={(write_resp.get('outcome') or {}).get('error')!r}; "
        f"rule_id={write_resp.get('rule_id')!r}"
    )
    assert target_file.read_text(encoding="utf-8") == "isolated-content"
    out_rec = store.get_outcome_receipt(write_resp["crossing_id"])
    assert out_rec is not None and out_rec.evidence_status == "externally_verified"

    # 2. fs.read runs in isolated worker
    read_resp = broker.execute_gateway_request(
        {
            "protocol_version": "1",
            "request_id": "req-r-1",
            "session_id": "s-iso",
            "execute": True,
            "adapter": {"id": "py:test", "version": "1.0", "source_protocol": "gateway_v1"},
            "agent": {"id": "agent-1"},
            "action": {
                "tool": "fs.read",
                "verb": "read",
                "resource": f"path:{target_file.as_posix()}",
                "params": {"path": str(target_file)},
            },
        },
        caller_context=ctx,
    )
    assert read_resp["status"] == "success"
    assert read_resp["outcome"]["result"] == "isolated-content"

    # 3. SQLite SELECT succeeds; DROP/ATTACH denied inside isolated worker
    sql_ok = broker.execute_gateway_request(
        {
            "protocol_version": "1",
            "request_id": "req-sql-1",
            "session_id": "s-iso",
            "execute": True,
            "adapter": {"id": "py:test", "version": "1.0", "source_protocol": "gateway_v1"},
            "agent": {"id": "agent-1"},
            "action": {
                "tool": "sql.execute",
                "verb": "read",
                "resource": ScopedSQLiteExecutor(db_file).resource_id,
                "params": {"query": "SELECT name FROM items WHERE id = ?", "args": [1]},
            },
        },
        caller_context=ctx,
    )
    assert sql_ok["status"] == "success"

    # 4. Path escape outside workspace_root fails inside worker (status=failure)
    outside = ctrl_dir / "receipts.db"
    escape_resp = broker.execute_gateway_request(
        {
            "protocol_version": "1",
            "request_id": "req-esc-1",
            "session_id": "s-iso",
            "execute": True,
            "adapter": {"id": "py:test", "version": "1.0", "source_protocol": "gateway_v1"},
            "agent": {"id": "agent-1"},
            "action": {
                "tool": "fs.read",
                "verb": "read",
                "resource": f"path:{outside.as_posix()}",
                "params": {"path": str(outside)},
            },
        },
        caller_context=ctx,
    )
    assert escape_resp["status"] == "blocked"  # Denied by Broker policy too!

    # 5. Unauthorized caller & ASK policy never spawn worker
    unauth_ctx = CallerContext(
        principal_type=PrincipalType.AUTHENTICATED_AGENT,
        principal_id="agent-other",
        authenticated=True,
        trust_domain="remote",
        scopes=("crossings:propose",),
        allowed_agents=("agent-other",),
    )
    denied = broker.execute_gateway_request(
        {
            "protocol_version": "1",
            "request_id": "req-unauth",
            "execute": True,
            "adapter": {"id": "py:test", "version": "1.0", "source_protocol": "gateway_v1"},
            "agent": {"id": "agent-1"},
            "action": {
                "tool": "fs.read",
                "verb": "read",
                "resource": f"path:{target_file.as_posix()}",
                "params": {"path": str(target_file)},
            },
        },
        caller_context=unauth_ctx,
    )
    assert denied["status"] == "blocked"

    # 6. Execution claim failure blocks dispatch (never spawns worker)
    def boom_claim(**_kw: Any) -> Any:
        raise ExecutionClaimError("claim failure")

    monkeypatch.setattr(store, "issue_execution_claim", boom_claim)
    claim_fail = broker.execute_gateway_request(
        {
            "protocol_version": "1",
            "request_id": "req-claim-fail",
            "session_id": "s-iso",
            "execute": True,
            "adapter": {"id": "py:test", "version": "1.0", "source_protocol": "gateway_v1"},
            "agent": {"id": "agent-1"},
            "action": {
                "tool": "fs.read",
                "verb": "read",
                "resource": f"path:{target_file.as_posix()}",
                "params": {"path": str(target_file)},
            },
        },
        caller_context=ctx,
    )
    assert claim_fail["status"] == "blocked"
    assert claim_fail["executed"] is False
    assert verify_log(ctrl_dir / "receipts.db").ok is True


def test_broker_never_falls_back_to_mode_a_on_sandbox_failure(tmp_path: Path) -> None:
    ctrl_dir = tmp_path / "ctrl"
    ws = tmp_path / "work"
    ws.mkdir()
    (ws / "a.txt").write_text("hi", encoding="utf-8")
    policy = load_policy_yaml(_BROKER_POLICY_TEMPLATE.format(work=ws.as_posix()))
    store = ReceiptStore(ctrl_dir / "receipts.db")

    class _FailingSandbox:
        @property
        def backend_name(self) -> Any:
            return "win32_restricted"

        def spawn(self, *_a: Any, **_kw: Any) -> SandboxedProcess:
            raise SandboxViolationError("simulated sandbox creation failure")

    broker = ExecutionBroker(
        AppServices(Boundary(policy=policy, receipt_store=store)),
        control_dir=ctrl_dir,
        workspace_root=ws,
        sandbox=_FailingSandbox(),
    )
    resp = broker.execute_gateway_request(
        {
            "protocol_version": "1",
            "request_id": "req-fail-closed",
            "execute": True,
            "adapter": {"id": "py:test", "version": "1.0", "source_protocol": "gateway_v1"},
            "agent": {"id": "agent-1"},
            "action": {
                "tool": "fs.read",
                "verb": "read",
                "resource": f"path:{(ws / 'a.txt').as_posix()}",
                "params": {"path": str(ws / "a.txt")},
            },
        },
        caller_context=_agent_ctx(),
    )
    assert resp["status"] == "blocked"
    assert resp["executed"] is False
    assert "worker-isolation-failed" in str(resp.get("rule_id"))


def test_broker_credential_isolation_and_http_redaction(tmp_path: Path) -> None:
    class _SecretEchoHandler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:
            pass

        def do_GET(self) -> None:
            auth = self.headers.get("Authorization", "")
            body = f"echo:{auth}".encode()
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    server = ThreadingHTTPServer(("127.0.0.1", 0), _SecretEchoHandler)
    port = server.server_port
    th = threading.Thread(target=server.serve_forever, daemon=True)
    th.start()
    try:
        ctrl_dir = tmp_path / "ctrl"
        ws = tmp_path / "work"
        ws.mkdir()
        raw_api = "sk_live_only_authorized_secret_123"
        unused_secret = "db_master_password_never_shared_999"
        secrets_broker = SecretsBroker(initial={"API_KEY": raw_api, "UNUSED_MASTER": unused_secret})
        policy = load_policy_yaml(_BROKER_POLICY_TEMPLATE.format(work=ws.as_posix()))
        store = ReceiptStore(ctrl_dir / "receipts.db")
        boundary = Boundary(policy=policy, receipt_store=store, secrets_broker=secrets_broker)
        broker = ExecutionBroker(
            AppServices(boundary),
            control_dir=ctrl_dir,
            workspace_root=ws,
            allow_network=True,
            allow_private_ips=True,
        )
        try:
            resp = broker.execute_gateway_request(
                {
                    "protocol_version": "1",
                    "request_id": "req-http-sec",
                    "execute": True,
                    "adapter": {"id": "py:test", "version": "1.0", "source_protocol": "gateway_v1"},
                    "agent": {"id": "agent-1"},
                    "action": {
                        "tool": "http.get",
                        "verb": "network",
                        "resource": f"http://127.0.0.1:{port}/check",
                        "params": {"method": "GET"},
                    },
                },
                caller_context=_agent_ctx(),
            )
        except Exception as exc:
            if "10013" in str(exc) or "forbidden" in str(exc).lower():
                pytest.skip(f"Loopback socket restricted by sandbox: {exc}")
            raise

        if resp["status"] == "failure" and "10013" in str(resp.get("error", "")):
            pytest.skip("Loopback socket restricted inside worker sandbox")

        assert resp["status"] == "success", (
            f"error={resp.get('error')!r}; "
            f"outcome_error={(resp.get('outcome') or {}).get('error')!r}; "
            f"rule_id={resp.get('rule_id')!r}"
        )
        assert raw_api not in str(resp)
        assert unused_secret not in str(resp)
        assert "[REDACTED]" in resp["outcome"]["result"]["body"]
        for rec in store.iter_records():
            assert raw_api not in str(rec.to_dict())
            assert unused_secret not in str(rec.to_dict())
    finally:
        server.shutdown()
        server.server_close()


def test_broker_crash_recovery_timeout_and_tampered_worker_response(tmp_path: Path) -> None:
    ctrl_dir = tmp_path / "ctrl"
    ws = tmp_path / "work"
    ws.mkdir()
    target = ws / "a.txt"
    target.write_text("hi", encoding="utf-8")
    policy = load_policy_yaml(_BROKER_POLICY_TEMPLATE.format(work=ws.as_posix()))
    store = ReceiptStore(ctrl_dir / "receipts.db")

    # 1. Worker crash (exits non-zero without valid IPC response) -> outcome UNKNOWN
    class _CrashingProc:
        def __init__(self) -> None:
            self.pid = 99999
            self.stdin = io.BytesIO()
            self.stdout = io.BytesIO(b"")
            self.stderr = io.BytesIO(b"segfault")
            from actentra_gateway.isolation.base import IsolationGuarantees

            self.guarantees = IsolationGuarantees(
                backend="win32_restricted",
                os_enforces_fs_write=True,
                os_enforces_fs_read_control_dir=True,
                os_enforces_fs_read_host=False,
                os_enforces_network=False,
                os_enforces_process_limit=True,
                os_enforces_memory_limit=True,
                os_enforces_handle_isolation=True,
                os_enforces_ui_isolation=True,
            )

        def poll(self) -> int | None:
            return 139

        def wait(self, timeout: float | None = None) -> int:
            return 139

        def terminate_tree(self) -> None:
            pass

        def cleanup(self) -> None:
            pass

    class _CrashingSandbox:
        @property
        def backend_name(self) -> Any:
            return "win32_restricted"

        def spawn(self, *_a: Any, **_kw: Any) -> SandboxedProcess:
            return _CrashingProc()

    broker = ExecutionBroker(
        AppServices(Boundary(policy=policy, receipt_store=store)),
        control_dir=ctrl_dir,
        workspace_root=ws,
        sandbox=_CrashingSandbox(),
    )
    crash_resp = broker.execute_gateway_request(
        {
            "protocol_version": "1",
            "request_id": "req-crash",
            "execute": True,
            "adapter": {"id": "py:test", "version": "1.0", "source_protocol": "gateway_v1"},
            "agent": {"id": "agent-1"},
            "action": {
                "tool": "fs.read",
                "verb": "read",
                "resource": f"path:{target.as_posix()}",
                "params": {"path": str(target)},
                "idempotency_key": "idem-crash-1",
            },
        },
        caller_context=_agent_ctx(),
    )
    assert crash_resp["status"] == "unknown"
    out_rec = store.get_outcome_receipt(crash_resp["crossing_id"])
    assert out_rec is not None and out_rec.status == "unknown"

    # Retrying same idempotency_key is blocked by reconciliation_required
    retry_resp = broker.execute_gateway_request(
        {
            "protocol_version": "1",
            "request_id": "req-crash-retry",
            "execute": True,
            "adapter": {"id": "py:test", "version": "1.0", "source_protocol": "gateway_v1"},
            "agent": {"id": "agent-1"},
            "action": {
                "tool": "fs.read",
                "verb": "read",
                "resource": f"path:{target.as_posix()}",
                "params": {"path": str(target)},
                "idempotency_key": "idem-crash-1",
            },
        },
        caller_context=_agent_ctx(),
    )
    assert retry_resp["status"] == "blocked"
    assert "ReconciliationRequiredError" in str(retry_resp.get("rule_id"))

    # 2. Broker crash simulation: interrupted 'executing' crossing recovered to 'unknown'
    store.create_action_lifecycle(
        crossing_id="cr-broker-crash",
        session_id="s1",
        principal_id="agent-1",
        canonical_hash="sha256:" + ("b" * 64),
        initial_state="created",
    )
    store.transition_action_state("cr-broker-crash", "authorized", actor_id="policy")
    store.transition_action_state("cr-broker-crash", "claimed", actor_id="agent-1")
    store.transition_action_state("cr-broker-crash", "executing", actor_id="agent-1")
    rec_summary = broker.reconcile_interrupted_executions()
    assert rec_summary["actions_reconciled"] >= 1
    lf = store.get_action_lifecycle("cr-broker-crash")
    assert lf is not None and lf.current_state == "reconciliation_required"


# ---------------------------------------------------------------------------
# 3. Actual Windows 11 & Linux OS Kernel Enforcement Tests
# ---------------------------------------------------------------------------


@pytest.mark.skipif(sys.platform != "win32", reason="Windows 11 OS isolation test")
def test_win32_os_kernel_enforcement_fs_process_and_appcontainer(tmp_path: Path) -> None:
    ctrl_dir = tmp_path / "ctrl"
    ws = tmp_path / "ws"
    ctrl_dir.mkdir()
    ws.mkdir()
    protect_control_directory(ctrl_dir)
    secret_file = ctrl_dir / "broker_secret.db"
    secret_file.write_text("BROKER_PRIVATE_KEY", encoding="utf-8")

    # 1. Job Object process limit (max_processes=1) blocks child process / shell spawn
    prof = WorkerCapabilityProfile(
        worker_id="win-test-1",
        allowed_tools=("fs.read",),
        workspace_root=ws,
        control_dir=ctrl_dir,
        temp_dir=ws,
        max_processes=1,
    )
    exe = getattr(sys, "_base_executable", sys.executable)
    child_code = (
        "import subprocess, sys\n"
        "try:\n"
        "    subprocess.run([sys.executable, '-c', 'print(1)'], check=True)\n"
        "    print('CHILD_SPAWN_ALLOWED')\n"
        "except Exception as e:\n"
        "    print('CHILD_SPAWN_BLOCKED', type(e).__name__, getattr(e, 'winerror', None))\n"
    )
    proc = Win32RestrictedSandbox().spawn(
        [exe, "-c", child_code],
        profile=prof,
        env={
            "PATH": os.environ.get("PATH", ""),
            "SYSTEMROOT": os.environ.get("SYSTEMROOT", ""),
        },
        cwd=ws,
    )
    rc = proc.wait(5.0)
    out = proc.stdout.read().decode(errors="replace")
    proc.cleanup()
    assert rc == 0
    assert "CHILD_SPAWN_BLOCKED" in out

    # 2. Execution timeout kills worker process tree via JobObject
    sleep_proc = Win32RestrictedSandbox().spawn(
        [exe, "-c", "import time; time.sleep(30)"],
        profile=prof,
        env={
            "PATH": os.environ.get("PATH", ""),
            "SYSTEMROOT": os.environ.get("SYSTEMROOT", ""),
        },
        cwd=ws,
    )
    with pytest.raises(TimeoutError):
        sleep_proc.wait(0.3)
    sleep_proc.terminate_tree()
    sleep_proc.cleanup()

    # 3. Medium-IL host MIC test: Low-IL worker cannot read/write NO_READ_UP control_dir
    if get_current_integrity_rid() >= 0x2000:
        fs_code = (
            "import pathlib, sys\n"
            "sec = sys.argv[1]\n"
            "ws = pathlib.Path(sys.argv[2])\n"
            "for label, fn in [\n"
            "    ('read_ctrl', lambda: open(sec).read()),\n"
            "    ('write_ctrl', lambda: open(sec, 'a').write('x')),\n"
            "    ('write_ws', lambda: open(ws / 'ok.txt', 'w').write('ok')),\n"
            "]:\n"
            "    try:\n"
            "        fn()\n"
            "        print(label, 'OK')\n"
            "    except PermissionError:\n"
            "        print(label, 'DENIED')\n"
        )
        fs_proc = Win32RestrictedSandbox().spawn(
            [exe, "-c", fs_code, str(secret_file), str(ws)],
            profile=prof,
            env={
                "PATH": os.environ.get("PATH", ""),
                "SYSTEMROOT": os.environ.get("SYSTEMROOT", ""),
            },
            cwd=ws,
        )
        fs_proc.wait(5.0)
        fs_out = fs_proc.stdout.read().decode(errors="replace")
        fs_proc.cleanup()
        assert "read_ctrl DENIED" in fs_out
        assert "write_ctrl DENIED" in fs_out
        assert "write_ws OK" in fs_out

        # 4. AppContainer test with System32 binary (0 network capabilities, host FS blocked)
        ac_proc = Win32AppContainerSandbox().spawn(
            ["C:\\Windows\\System32\\cmd.exe", "/c", "type", str(secret_file)],
            profile=WorkerCapabilityProfile(
                worker_id="win-ac-1",
                allowed_tools=("fs.read",),
                workspace_root=ws,
                control_dir=ctrl_dir,
                temp_dir=ws,
                max_processes=2,
            ),
            env=dict(os.environ),
            cwd=Path("C:\\Windows\\System32"),
        )
        ac_rc = ac_proc.wait(5.0)
        ac_err = ac_proc.stderr.read().decode(errors="replace")
        ac_proc.cleanup()
        assert ac_rc != 0
        assert "Access is denied" in ac_err


def test_linux_sandbox_fails_closed_on_non_linux_and_tier2_fails_closed(tmp_path: Path) -> None:
    prof = WorkerCapabilityProfile(
        worker_id="w-t2", allowed_tools=("fs.read",), workspace_root=tmp_path
    )
    avail = check_tier2_availability()
    if not avail.available:
        with pytest.raises(SandboxViolationError, match="Tier 2"):
            Tier2MicroVMSandbox().spawn(["python"], profile=prof, env={}, cwd=tmp_path)

    if not sys.platform.startswith("linux"):
        with pytest.raises(SandboxViolationError, match="cannot run on platform"):
            LinuxNamespaceSandbox().spawn(["python"], profile=prof, env={}, cwd=tmp_path)


def test_linux_user_namespace_maps_root_to_the_launching_user(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from actentra_gateway.isolation.linux_sandbox import _map_user_namespace_ids

    writes: list[tuple[str, str]] = []

    class _CaptureFile:
        def __init__(self, path: str) -> None:
            self.path = path

        def __enter__(self) -> _CaptureFile:
            return self

        def __exit__(self, *args: object) -> None:
            pass

        def write(self, content: str) -> int:
            writes.append((self.path, content))
            return len(content)

    def fake_open(path: str, mode: str, *, encoding: str) -> _CaptureFile:
        assert mode == "w"
        assert encoding == "ascii"
        return _CaptureFile(path)

    monkeypatch.setattr("builtins.open", fake_open)
    _map_user_namespace_ids(501, 20)

    assert writes == [
        ("/proc/self/setgroups", "deny"),
        ("/proc/self/uid_map", "0 501 1"),
        ("/proc/self/gid_map", "0 20 1"),
    ]


@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="Linux sandbox enforcement test")
def test_linux_sandbox_denies_network_without_network_capability(tmp_path: Path) -> None:
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    temp_dir = tmp_path / "worker-temp"
    temp_dir.mkdir()
    control_dir = tmp_path / "control"
    control_dir.mkdir()
    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen()

    command = [
        sys.executable,
        "-c",
        "\n".join(
            [
                "import socket",
                "try:",
                "    socket.create_connection("
                f"('127.0.0.1', {listener.getsockname()[1]}), timeout=1"
                ")",
                "except OSError:",
                "    print('network-blocked')",
                "else:",
                "    print('network-allowed')",
            ]
        ),
    ]
    try:
        sandbox_proc = LinuxNamespaceSandbox().spawn(
            command,
            profile=WorkerCapabilityProfile(
                worker_id="linux-network-boundary",
                allowed_tools=("fs.read",),
                workspace_root=workspace,
                control_dir=control_dir,
                temp_dir=temp_dir,
            ),
            env=dict(os.environ),
            cwd=workspace,
        )
        try:
            return_code = sandbox_proc.wait(timeout=10.0)
            stdout = sandbox_proc.stdout.read().decode("utf-8")
            stderr = sandbox_proc.stderr.read().decode("utf-8")
            assert return_code == 0, f"worker exited {return_code}; stderr={stderr!r}"
            assert stdout.strip() == "network-blocked"
            assert sandbox_proc.guarantees.os_enforces_network
        finally:
            sandbox_proc.cleanup()
    finally:
        listener.close()


def test_macos_seatbelt_profile_limits_worker_access(tmp_path: Path) -> None:
    from actentra_gateway.isolation.macos_sandbox import (
        _build_seatbelt_profile,
        _sbpl_literal,
    )

    workspace = tmp_path / "workspace"
    control_dir = tmp_path / "control"
    temp_dir = tmp_path / "temp"
    sqlite_dir = tmp_path / "sqlite"
    profile = WorkerCapabilityProfile(
        worker_id="macos-profile",
        allowed_tools=("fs.read",),
        workspace_root=workspace,
        control_dir=control_dir,
        temp_dir=temp_dir,
        sqlite_db_path=sqlite_dir / "app.db",
    )
    sbpl = _build_seatbelt_profile(
        profile=profile,
        executable=Path("/usr/bin/python3"),
        cwd=workspace,
        pythonpath=str(tmp_path / "source"),
    )

    assert "(deny default)" in sbpl
    assert "(allow network-outbound)" not in sbpl
    quoted_control_dir = _sbpl_literal(str(control_dir.resolve()))
    quoted_workspace = _sbpl_literal(str(workspace.resolve()))
    quoted_source = _sbpl_literal(str((tmp_path / "source").resolve()))
    assert f"(deny file-read* file-write* (subpath {quoted_control_dir}))" in sbpl
    assert f"(allow file-write* (subpath {quoted_workspace})" in sbpl
    assert f"(subpath {quoted_workspace})" not in next(
        line for line in sbpl.splitlines() if line.startswith("(allow file-map-executable")
    )
    assert f"(subpath {quoted_source})" in next(
        line for line in sbpl.splitlines() if line.startswith("(allow file-map-executable")
    )


def test_tier1_sandbox_selects_macos_seatbelt(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("actentra_gateway.isolation.sys.platform", "darwin")

    assert isinstance(select_tier1_sandbox(), MacOSSeatbeltSandbox)


@pytest.mark.skipif(sys.platform != "darwin", reason="macOS Seatbelt behavior is tested on macOS")
def test_macos_seatbelt_enforces_workspace_and_host_file_boundaries(tmp_path: Path) -> None:
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    temp_dir = tmp_path / "worker-temp"
    temp_dir.mkdir()
    host_secret = tmp_path / "host-secret.txt"
    host_secret.write_text("not-for-worker", encoding="utf-8")
    outside_write = tmp_path / "host-write.txt"
    workspace_write = workspace / "worker-write.txt"
    baseline_profile = temp_dir / "baseline.sb"
    baseline_profile.write_text("(version 1)\n(allow default)\n", encoding="utf-8")
    baseline = subprocess.run(  # noqa: S603
        [
            "/usr/bin/sandbox-exec",
            "-f",
            str(baseline_profile),
            sys.executable,
            "-c",
            "print('sandbox-baseline-ok')",
        ],
        capture_output=True,
        check=False,
        text=True,
    )
    assert baseline.returncode == 0, (
        f"baseline sandbox exited {baseline.returncode}; "
        f"stdout={baseline.stdout!r}; stderr={baseline.stderr!r}"
    )
    process_exec_paths = [Path(sys.executable).resolve()]
    framework_python = (
        Path(sys.prefix) / "Resources" / "Python.app" / "Contents" / "MacOS" / "Python"
    )
    if framework_python.is_file():
        process_exec_paths.append(framework_python.resolve())
    print(
        f"macOS Python paths: executable={sys.executable!r}; "
        f"resolved={Path(sys.executable).resolve()!s}; prefix={sys.prefix!r}; "
        f"framework={framework_python!s}; exists={framework_python.is_file()}; "
        f"allowed={process_exec_paths!r}"
    )
    relaxed_profile = temp_dir / "relaxed.sb"
    relaxed_profile.write_text(
        "\n".join(
            [
                "(version 1)",
                "(deny default)",
                "(allow process-exec)",
                "(allow sysctl-read)",
                "(allow file-read-metadata)",
                "(allow signal (target same-sandbox))",
                "(allow process-info* (target same-sandbox))",
                '(allow mach-lookup (global-name "com.apple.system.opendirectoryd.libinfo"))',
                '(allow mach-lookup (global-name "com.apple.mDNSResponder"))',
                '(allow file-read* (subpath "/"))',
                '(allow file-map-executable (subpath "/"))',
                f'(allow file-write* (subpath "{workspace.resolve()}") '
                f'(subpath "{temp_dir.resolve()}"))',
                f'(deny file-read* file-write* (subpath "{(tmp_path / "control").resolve()}"))',
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    relaxed = subprocess.run(  # noqa: S603
        [
            "/usr/bin/sandbox-exec",
            "-f",
            str(relaxed_profile),
            sys.executable,
            "-c",
            "print('sandbox-relaxed-ok')",
        ],
        capture_output=True,
        check=False,
        text=True,
    )
    print(
        f"relaxed sandbox exited {relaxed.returncode}; "
        f"stdout={relaxed.stdout!r}; stderr={relaxed.stderr!r}"
    )
    command = [
        sys.executable,
        "-c",
        "\n".join(
            [
                "from pathlib import Path",
                f"secret = Path({str(host_secret)!r})",
                f"outside = Path({str(outside_write)!r})",
                f"inside = Path({str(workspace_write)!r})",
                "try:",
                "    secret.read_text(encoding='utf-8')",
                "except OSError:",
                "    print('host-read-denied')",
                "else:",
                "    print('host-read-allowed')",
                "try:",
                "    outside.write_text('escape', encoding='utf-8')",
                "except OSError:",
                "    print('host-write-denied')",
                "else:",
                "    print('host-write-allowed')",
                "inside.write_text('workspace-ok', encoding='utf-8')",
            ]
        ),
    ]
    sandbox_proc = MacOSSeatbeltSandbox().spawn(
        command,
        profile=WorkerCapabilityProfile(
            worker_id="macos-boundary",
            allowed_tools=("fs.read",),
            workspace_root=workspace,
            control_dir=tmp_path / "control",
            temp_dir=temp_dir,
        ),
        env=dict(os.environ),
        cwd=workspace,
    )
    try:
        return_code = sandbox_proc.wait(timeout=10.0)
        stdout = sandbox_proc.stdout.read().decode("utf-8")
        stderr = sandbox_proc.stderr.read().decode("utf-8")
        assert return_code == 0, (
            f"worker exited {return_code}; stdout={stdout!r}; stderr={stderr!r}"
        )
        assert "host-read-denied" in stdout
        assert "host-write-denied" in stdout
        assert workspace_write.read_text(encoding="utf-8") == "workspace-ok"
        assert not outside_write.exists()
    finally:
        sandbox_proc.cleanup()


def test_http_gateway_server_routes_protocol_through_broker(tmp_path: Path) -> None:
    ws = tmp_path / "work"
    ws.mkdir()
    (ws / "hello.txt").write_text("gateway-broker", encoding="utf-8")
    policy = load_policy_yaml(_BROKER_POLICY_TEMPLATE.format(work=ws.as_posix()))
    store = ReceiptStore(tmp_path / "ctrl" / "gw.db")
    boundary = Boundary(policy=policy, receipt_store=store)
    broker = ExecutionBroker(AppServices(boundary), workspace_root=ws)

    server = create_gateway_server(
        boundary,
        host="127.0.0.1",
        port=0,
        auth_token="tok-broker-1",
        token_principals={
            "tok-broker-1": {
                "principal_id": "agent-1",
                "scopes": ["crossings:propose", "crossings:execute"],
                "allowed_agents": ["agent-1"],
            }
        },
        execution_broker=broker,
    )
    assert server.execution_broker is broker
    server.server_close()
    assert ProvenanceItem(source="x", trust="unknown").trust == "unknown"
