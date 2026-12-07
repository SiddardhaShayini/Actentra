"""Phase 1 security hardening regression and adversarial tests."""

from __future__ import annotations

import http.client
import sqlite3
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.error import URLError

import pytest

from actentra import ActionBlockedError, Boundary, FunctionCallAdapter, PostconditionFailedError
from actentra_core.checkpoints import (
    FileCheckpointAnchor,
    KeyRing,
    SecurityProfile,
    create_key_record,
    generate_ed25519_keypair,
)
from actentra_core.claims import ExecutionClaim, ExecutionClaimError
from actentra_core.envelope import (
    IntentInfo,
    ProvenanceItem,
    build_envelope,
    compute_approval_context_hash,
)
from actentra_core.identity import (
    CallerContext,
    PrincipalType,
    make_local_caller_context,
)
from actentra_core.lifecycle import ReconciliationRequiredError
from actentra_core.policy import load_policy_yaml
from actentra_core.receipts import ReceiptStore, verify_log
from actentra_executors.fs import ExecutorError, LocalFSExecutor
from actentra_executors.http import IndeterminateOutcomeError, ScopedHTTPExecutor, ScopedHTTPTools
from actentra_executors.verifiers import WorkspaceFileVerifier
from actentra_gateway.mcp_proxy import MCPStdioProxy
from actentra_gateway.services import AppServices, ExecutorRegistry

_ALLOW_ALL_POLICY = """
version: 1
defaults: { verdict: deny }
rules:
  - id: allow-read
    match: { tool: "fs.read", verb: "read" }
    verdict: allow
  - id: allow-http
    match: { tool: "http.*", verb: "network" }
    verdict: allow
  - id: allow-ping
    match: { tool: "ping" }
    verdict: allow
  - id: allow-mcp-ping
    match: { tool: "mcp.ping" }
    verdict: allow
  - id: ask-write
    match: { tool: "fs.write", verb: "write" }
    verdict: ask
"""


# ---------------------------------------------------------------------------
# P0: Execution claim must fail closed
# ---------------------------------------------------------------------------


def test_p0_claim_issuance_succeeds_and_executes(tmp_path: Path) -> None:
    db_path = tmp_path / "p0_ok.db"
    boundary = Boundary(
        policy=load_policy_yaml(_ALLOW_ALL_POLICY),
        receipt_store=ReceiptStore(db_path),
    )
    reg = ExecutorRegistry()
    called: list[str] = []

    def ok_exec(env: Any, _dec: Any) -> dict[str, Any]:
        called.append(env.crossing_id)
        return {"ok": True}

    reg.register("ping", ok_exec)
    svc = AppServices(boundary, executor_registry=reg)
    resp = svc.submit_crossing(
        {"tool": "ping", "verb": "read", "resource": "ping:health"},
        execute=True,
    )
    assert resp["executed"] is True
    assert resp["outcome"]["status"] == "success"
    assert len(called) == 1


def test_p0_claim_issuance_exception_blocks_executor_and_records_blocked(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db_path = tmp_path / "p0_fail.db"
    store = ReceiptStore(db_path)
    boundary = Boundary(policy=load_policy_yaml(_ALLOW_ALL_POLICY), receipt_store=store)
    reg = ExecutorRegistry()
    called = False

    def should_not_run(_env: Any, _dec: Any) -> dict[str, Any]:
        nonlocal called
        called = True
        return {"ok": True}

    reg.register("ping", should_not_run)
    svc = AppServices(boundary, executor_registry=reg)

    def boom(**_kwargs: Any) -> ExecutionClaim:
        raise ExecutionClaimError("simulated claim store failure")

    monkeypatch.setattr(store, "issue_execution_claim", boom)

    resp = svc.submit_crossing(
        {"tool": "ping", "verb": "read", "resource": "ping:health", "idempotency_key": "k-p0-1"},
        execute=True,
    )
    assert called is False
    assert resp["executed"] is False
    assert resp["outcome"]["status"] == "blocked"
    assert resp["outcome"]["rule_id"] == "kernel:claim-issuance-failed"

    out_rec = store.get_outcome_receipt(resp["crossing_id"])
    assert out_rec is not None
    assert out_rec.status == "failure"
    assert out_rec.reason == "execution_claim_failed"


def test_p0_invalid_or_expired_claim_blocks_execution(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db_path = tmp_path / "p0_invalid_claim.db"
    store = ReceiptStore(db_path)
    boundary = Boundary(policy=load_policy_yaml(_ALLOW_ALL_POLICY), receipt_store=store)
    reg = ExecutorRegistry()
    called = False

    def should_not_run(_env: Any, _dec: Any) -> dict[str, Any]:
        nonlocal called
        called = True
        return {"ok": True}

    reg.register("ping", should_not_run)
    svc = AppServices(boundary, executor_registry=reg)

    def return_expired_claim(**kwargs: Any) -> ExecutionClaim:
        return ExecutionClaim(
            claim_id="claim_00000000000000000000000000",
            crossing_id=kwargs["crossing_id"],
            executor_principal_id=kwargs["executor_principal_id"],
            session_id=kwargs["session_id"],
            canonical_hash=kwargs["canonical_hash"],
            status="issued",
            issued_at="2020-01-01T00:00:00Z",
            expires_at=time.time() - 60.0,
        )

    monkeypatch.setattr(store, "issue_execution_claim", return_expired_claim)
    resp = svc.submit_crossing(
        {"tool": "ping", "verb": "read", "resource": "ping:health"},
        execute=True,
    )
    assert called is False
    assert resp["executed"] is False
    assert resp["outcome"]["status"] == "blocked"


def test_p0_claim_cannot_be_reused(tmp_path: Path) -> None:
    store = ReceiptStore(tmp_path / "p0_reuse.db")
    claim = store.issue_execution_claim(
        crossing_id="cr-1",
        executor_principal_id="agent-1",
        session_id="sess-1",
        canonical_hash="sha256:" + ("a" * 64),
    )
    store.consume_execution_claim(
        claim.claim_id,
        executor_principal_id="agent-1",
        crossing_id="cr-1",
        canonical_hash="sha256:" + ("a" * 64),
    )
    with pytest.raises(ExecutionClaimError):
        store.consume_execution_claim(
            claim.claim_id,
            executor_principal_id="agent-1",
            crossing_id="cr-1",
            canonical_hash="sha256:" + ("a" * 64),
        )


# ---------------------------------------------------------------------------
# P1: Correct execution outcome semantics
# ---------------------------------------------------------------------------


class _OutcomeHTTPHandler(BaseHTTPRequestHandler):
    def log_message(self, format: str, *args: Any) -> None:
        pass

    def do_GET(self) -> None:
        if self.path == "/ok":
            body = b"ok"
            self.send_response(200)
            self.send_header("Content-Length", "2")
            self.end_headers()
            self.wfile.write(body)
        elif self.path == "/bad":
            body = b"bad request"
            self.send_response(400)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        elif self.path == "/err500":
            body = b"server error"
            self.send_response(500)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        elif self.path == "/slow":
            time.sleep(0.4)
            body = b"late"
            self.send_response(200)
            self.send_header("Content-Length", "4")
            self.end_headers()
            self.wfile.write(body)
        else:
            self.send_response(404)
            self.end_headers()


def test_p1_http_2xx_4xx_5xx_timeout_and_receipts(tmp_path: Path) -> None:
    server = ThreadingHTTPServer(("127.0.0.1", 0), _OutcomeHTTPHandler)
    port = server.server_port
    th = threading.Thread(target=server.serve_forever, daemon=True)
    th.start()

    try:
        db_path = tmp_path / "p1_http.db"
        store = ReceiptStore(db_path)
        boundary = Boundary(policy=load_policy_yaml(_ALLOW_ALL_POLICY), receipt_store=store)
        executor = ScopedHTTPExecutor(allow_private_ips=True, default_timeout_seconds=0.1)
        tools = ScopedHTTPTools(boundary, executor)

        try:
            r200 = tools.get(f"http://127.0.0.1:{port}/ok")
        except (OSError, ExecutorError) as exc:
            if "10013" in str(exc) or "forbidden" in str(exc).lower():
                pytest.skip(f"Loopback socket restricted by sandbox: {exc}")
            raise

        assert r200["status_code"] == 200
        assert r200["ok"] is True
        assert r200["outcome_status"] == "success"

        r400 = tools.get(f"http://127.0.0.1:{port}/bad")
        assert r400["status_code"] == 400
        assert r400["ok"] is False
        assert r400["outcome_status"] == "failure"

        r500 = tools.get(f"http://127.0.0.1:{port}/err500")
        assert r500["status_code"] == 500
        assert r500["ok"] is False
        assert r500["outcome_status"] == "failure"

        # Timeout after request may have reached server -> IndeterminateOutcomeError + unknown
        with pytest.raises(IndeterminateOutcomeError):
            boundary.execute(
                tool="http.get",
                verb="network",
                resource=f"http://127.0.0.1:{port}/slow",
                idempotency_key="idem-slow-1",
                fn=executor.execute,
            )

        # Retrying same idempotency_key MUST fail closed with ReconciliationRequiredError
        with pytest.raises(ReconciliationRequiredError):
            boundary.execute(
                tool="http.get",
                verb="network",
                resource=f"http://127.0.0.1:{port}/slow",
                idempotency_key="idem-slow-1",
                fn=executor.execute,
            )

        outcomes = [r for r in store.iter_records() if r.record_type == "outcome"]
        statuses = [r.status for r in outcomes]
        assert statuses == ["success", "failure", "failure", "unknown"]
        assert outcomes[-1].evidence_status == "unknown"

        vr = verify_log(db_path)
        assert vr.ok is True
    finally:
        server.shutdown()
        server.server_close()


def test_p1_http_connection_refused_vs_malformed_response(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db_path = tmp_path / "p1_http_mock.db"
    store = ReceiptStore(db_path)
    boundary = Boundary(policy=load_policy_yaml(_ALLOW_ALL_POLICY), receipt_store=store)
    executor = ScopedHTTPExecutor(allow_private_ips=True)
    monkeypatch.setattr(executor, "_verify_destination_ip", lambda *_a, **_kw: ["93.184.216.34"])

    # 1. Connection refused before dispatch -> ExecutorError (failure, NOT unknown)
    class _RefusedOpener:
        def open(self, *_a: Any, **_kw: Any) -> Any:
            raise URLError(ConnectionRefusedError("refused"))

    monkeypatch.setattr("urllib.request.build_opener", lambda *_a: _RefusedOpener())
    with pytest.raises(ExecutorError) as exc_refused:
        boundary.execute(
            tool="http.get",
            verb="network",
            resource="https://example.com/api",
            fn=executor.execute,
        )
    assert not isinstance(exc_refused.value, IndeterminateOutcomeError)

    # 2. IncompleteRead (malformed/incomplete HTTP response) -> IndeterminateOutcomeError (unknown)
    class _IncompleteOpener:
        def open(self, *_a: Any, **_kw: Any) -> Any:
            raise http.client.IncompleteRead(b"partial")

    monkeypatch.setattr("urllib.request.build_opener", lambda *_a: _IncompleteOpener())
    with pytest.raises(IndeterminateOutcomeError):
        boundary.execute(
            tool="http.get",
            verb="network",
            resource="https://example.com/api",
            fn=executor.execute,
        )

    outcomes = [r.status for r in store.iter_records() if r.record_type == "outcome"]
    assert outcomes == ["failure", "unknown"]
    assert verify_log(db_path).ok is True


def test_p1_postcondition_outcomes_pass_fail_unverifiable(tmp_path: Path) -> None:
    work = tmp_path / "work"
    work.mkdir()
    policy = load_policy_yaml(
        f"""
version: 1
defaults: {{ verdict: deny }}
rules:
  - id: allow-write
    match: {{ tool: "fs.write", verb: "write", resource: "path:{work.as_posix()}/**" }}
    verdict: allow
    constraints:
      require_postcondition: true
      postcondition: digest_match
"""
    )
    db_path = tmp_path / "post.db"
    store = ReceiptStore(db_path)
    verifier = WorkspaceFileVerifier(work)
    fs_exec = LocalFSExecutor(work)
    boundary = Boundary(policy=policy, receipt_store=store, verifier=verifier)

    # 1. Pass
    target = work / "ok.txt"
    boundary.execute(
        tool="fs.write",
        verb="write",
        resource=f"path:{target.as_posix()}",
        params={"path": str(target), "content": "hello"},
        fn=fs_exec.execute,
    )
    # 2. Fail (lying executor writes wrong content)
    bad_target = work / "bad.txt"
    with pytest.raises(PostconditionFailedError):
        boundary.execute(
            tool="fs.write",
            verb="write",
            resource=f"path:{bad_target.as_posix()}",
            params={"path": str(bad_target), "content": "expected"},
            fn=lambda _e, _d: bad_target.write_text("tampered", encoding="utf-8"),
            raise_on_postcondition_failure=True,
        )
    # 3. Unverifiable (no verifier)
    boundary_no_ver = Boundary(policy=policy, receipt_store=store, verifier=None)
    unv_target = work / "unv.txt"
    with pytest.raises(PostconditionFailedError) as exc_unv:
        boundary_no_ver.execute(
            tool="fs.write",
            verb="write",
            resource=f"path:{unv_target.as_posix()}",
            params={"path": str(unv_target), "content": "x"},
            fn=fs_exec.execute,
            raise_on_postcondition_failure=True,
        )
    assert exc_unv.value.outcome_status == "unknown"

    outcomes = [r.status for r in store.iter_records() if r.record_type == "outcome"]
    assert outcomes == ["success", "failure", "unknown"]
    assert verify_log(db_path).ok is True


# ---------------------------------------------------------------------------
# P1: Strict malformed-argument rejection
# ---------------------------------------------------------------------------


def test_p1_function_call_adapter_rejects_malformed_arguments(tmp_path: Path) -> None:
    boundary = Boundary(
        policy=load_policy_yaml(_ALLOW_ALL_POLICY),
        receipt_store=ReceiptStore(tmp_path / "fca.db"),
    )
    adapter = FunctionCallAdapter(boundary)
    calls = 0

    def ping() -> str:
        nonlocal calls
        calls += 1
        return "pong"

    adapter.register_tool("ping", ping, verb="read", resource_fn=lambda _a: "ping:health")

    malformed_payloads: list[dict[str, Any]] = [
        {"id": "c1", "name": "ping"},  # missing arguments
        {"id": "c2", "name": "ping", "arguments": None},
        {"id": "c3", "name": "ping", "arguments": []},
        {"id": "c4", "name": "ping", "arguments": ""},
        {"id": "c5", "name": "ping", "arguments": "not-json"},
        {"id": "c6", "name": "ping", "arguments": "[]"},
        {"id": "c7", "name": "ping", "arguments": 123},
        {"id": "c8", "name": "ping", "arguments": False},
        {"id": "c9", "function": {"name": "ping", "arguments": "{bad"}},
        {"id": "c10", "function": {"name": "", "arguments": "{}"}},
        {"id": "c11", "name": "unknown_tool", "arguments": {}},
    ]
    for payload in malformed_payloads:
        resp = adapter.execute_call(payload)
        assert resp["is_error"] is True, f"Expected error for payload {payload!r}"
    assert calls == 0

    # Valid empty object {} and "{}" succeed
    ok1 = adapter.execute_call({"id": "ok1", "name": "ping", "arguments": {}})
    ok2 = adapter.execute_call({"id": "ok2", "function": {"name": "ping", "arguments": "{}"}})
    assert ok1["is_error"] is False and ok1["content"] == "pong"
    assert ok2["is_error"] is False and ok2["content"] == "pong"
    assert calls == 2


def test_p1_mcp_proxy_rejects_malformed_arguments(tmp_path: Path) -> None:
    boundary = Boundary(
        policy=load_policy_yaml(_ALLOW_ALL_POLICY),
        receipt_store=ReceiptStore(tmp_path / "mcp_strict.db"),
    )
    forwarded: list[dict[str, Any]] = []

    def forward(msg: dict[str, Any]) -> dict[str, Any]:
        forwarded.append(msg)
        return {"jsonrpc": "2.0", "id": msg.get("id"), "result": {"content": []}}

    proxy = MCPStdioProxy(boundary=boundary, forward=forward, taint_on_untrusted_tool=False)

    malformed_msgs: list[dict[str, Any]] = [
        {
            "id": 1,
            "method": "tools/call",
            "params": {"name": "ping", "arguments": {}},
        },  # no jsonrpc
        {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "ping"}},  # missing
        {
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {"name": "ping", "arguments": None},
        },
        {
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {"name": "ping", "arguments": []},
        },
        {
            "jsonrpc": "2.0",
            "id": 5,
            "method": "tools/call",
            "params": {"name": "ping", "arguments": ""},
        },
        {
            "jsonrpc": "2.0",
            "id": 6,
            "method": "tools/call",
            "params": {"name": "ping", "arguments": "str"},
        },
        {
            "jsonrpc": "2.0",
            "id": 7,
            "method": "tools/call",
            "params": {"name": "ping", "arguments": 123},
        },
        {
            "jsonrpc": "2.0",
            "id": 8,
            "method": "tools/call",
            "params": {"name": "ping", "arguments": False},
        },
        {"jsonrpc": "2.0", "id": 9, "method": "tools/call", "params": {"arguments": {}}},
    ]
    for m in malformed_msgs:
        r = proxy.handle_message(m)
        assert r is not None and "error" in r, f"Expected JSON-RPC error for {m!r}"
    assert forwarded == []

    # Unknown tool denied by default without forwarding
    unk = proxy.handle_message(
        {
            "jsonrpc": "2.0",
            "id": 10,
            "method": "tools/call",
            "params": {"name": "unknown_tool", "arguments": {}},
        }
    )
    assert unk is not None and unk["result"]["isError"] is True
    assert forwarded == []

    # Valid empty object {} succeeds
    ok = proxy.handle_message(
        {
            "jsonrpc": "2.0",
            "id": 11,
            "method": "tools/call",
            "params": {"name": "ping", "arguments": {}},
        }
    )
    assert ok is not None and "result" in ok and "isError" not in ok["result"]
    assert len(forwarded) == 1


# ---------------------------------------------------------------------------
# P2: Approval authorization-context integrity
# ---------------------------------------------------------------------------


def test_p2_approval_context_binding_and_concurrent_consumption(tmp_path: Path) -> None:
    work = tmp_path / "work"
    work.mkdir()
    policy = load_policy_yaml(
        f"""
version: 1
defaults: {{ verdict: deny }}
rules:
  - id: ask-write
    match: {{ tool: "fs.write", verb: "write", resource: "path:{work.as_posix()}/**" }}
    verdict: ask
"""
    )
    db_path = tmp_path / "appr.db"
    store = ReceiptStore(db_path)
    boundary = Boundary(policy=policy, receipt_store=store, session_id="s-appr", agent_id="ag-1")
    target = work / "note.txt"
    res = f"path:{target.as_posix()}"

    env_trusted = build_envelope(
        tool="fs.write",
        verb="write",
        resource=res,
        params={"path": str(target), "content": "hi"},
        session_id="s-appr",
        agent_id="ag-1",
        user_goal="save note",
        declared_by="human",
        provenance=[ProvenanceItem(source="cli", trust="trusted")],
    )
    boundary.grant_approval_for_envelope(env_trusted)

    # 1. Same action + same context succeeds once, then reuse fails
    out = boundary.execute(
        tool="fs.write",
        verb="write",
        resource=res,
        params={"path": str(target), "content": "hi"},
        user_goal="save note",
        declared_by="human",
        provenance=[ProvenanceItem(source="cli", trust="trusted")],
        fn=lambda _e, _d: "written",
    )
    assert out == "written"

    with pytest.raises(ActionBlockedError):
        boundary.execute(
            tool="fs.write",
            verb="write",
            resource=res,
            params={"path": str(target), "content": "hi"},
            user_goal="save note",
            declared_by="human",
            provenance=[ProvenanceItem(source="cli", trust="trusted")],
            fn=lambda _e, _d: "reused",
        )

    # 2. Re-grant, then changed intent MUST fail
    boundary.grant_approval_for_envelope(env_trusted)
    with pytest.raises(ActionBlockedError):
        boundary.execute(
            tool="fs.write",
            verb="write",
            resource=res,
            params={"path": str(target), "content": "hi"},
            user_goal="exfiltrate",
            declared_by="agent",
            provenance=[ProvenanceItem(source="cli", trust="trusted")],
            fn=lambda _e, _d: "should_not_run",
        )

    # 3. Changed provenance (trusted -> untrusted) MUST fail
    with pytest.raises(ActionBlockedError):
        boundary.execute(
            tool="fs.write",
            verb="write",
            resource=res,
            params={"path": str(target), "content": "hi"},
            user_goal="save note",
            declared_by="human",
            provenance=[ProvenanceItem(source="email", trust="untrusted")],
            fn=lambda _e, _d: "should_not_run",
        )

    # 4. Descriptive framework/model changes do not alter approval_context_hash
    env_diff_meta = build_envelope(
        tool="fs.write",
        verb="write",
        resource=res,
        params={"path": str(target), "content": "hi"},
        session_id="s-appr",
        agent_id="ag-1",
        framework="other-fw",
        model="other-model",
        user_goal="save note",
        declared_by="human",
        provenance=[ProvenanceItem(source="cli", trust="trusted")],
    )
    assert compute_approval_context_hash(envelope=env_trusted) == compute_approval_context_hash(
        envelope=env_diff_meta
    )

    # 5. Concurrent persistent approval consumption: only 1 thread wins
    svc = AppServices(boundary)
    sub = svc.submit_crossing(
        {
            "tool": "fs.write",
            "verb": "write",
            "resource": res,
            "params": {"path": str(target), "content": "hi"},
            "session_id": "s-appr",
            "agent_id": "ag-1",
            "user_goal": "save note",
            "provenance": [{"source": "cli", "trust": "trusted"}],
        }
    )
    cid = sub["crossing_id"]
    svc.resolve_approval(cid, approved=True, execute=False)

    wins: list[bool] = []
    lock = threading.Lock()

    def try_claim() -> None:
        won = store.claim_approval_for_execution(cid)
        with lock:
            wins.append(won)

    threads = [threading.Thread(target=try_claim) for _ in range(8)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert wins.count(True) == 1

    # 6. Legacy pending_approvals row with NULL approval_context_hash remains readable
    conn = sqlite3.connect(db_path)
    conn.execute(
        "UPDATE pending_approvals SET approval_context_hash = NULL WHERE crossing_id = ?;",
        (cid,),
    )
    conn.commit()
    conn.close()
    legacy_rec = store.get_pending_approval(cid)
    assert legacy_rec is not None and legacy_rec.approval_context_hash is None
    assert IntentInfo(user_goal="save note").user_goal == "save note"


# ---------------------------------------------------------------------------
# P2: Identity and caller-context enforcement
# ---------------------------------------------------------------------------


def test_p2_identity_enforcement_by_security_profile(tmp_path: Path) -> None:
    policy = load_policy_yaml(_ALLOW_ALL_POLICY)
    priv, pub = generate_ed25519_keypair()
    ring = KeyRing([create_key_record(pub)])
    anchor = FileCheckpointAnchor(tmp_path / "anchor")

    # 1. LOCAL_DEV allows missing CallerContext
    b_dev = Boundary(
        policy=policy,
        receipt_store=ReceiptStore(tmp_path / "dev.db"),
        security_profile=SecurityProfile.LOCAL_DEV,
    )
    assert (
        b_dev.execute(tool="ping", verb="read", resource="ping:1", fn=lambda _e, _d: "ok") == "ok"
    )

    # 2. CONTROLLED_PILOT / EXTERNAL_PRODUCTION reject missing or unauthenticated CallerContext
    for prof in (SecurityProfile.CONTROLLED_PILOT, SecurityProfile.EXTERNAL_PRODUCTION):
        b_strict = Boundary(
            policy=policy,
            receipt_store=ReceiptStore(tmp_path / f"{prof.value}.db"),
            security_profile=prof,
        )
        with pytest.raises(ActionBlockedError) as exc_missing:
            b_strict.execute(tool="ping", verb="read", resource="ping:1", fn=lambda _e, _d: "no")
        assert exc_missing.value.decision.rule_id == "identity:unauthenticated-caller"

        unauth = CallerContext(
            principal_type=PrincipalType.AUTHENTICATED_AGENT,
            principal_id="agent-x",
            authenticated=False,
            trust_domain="local",
            scopes=("crossings:execute",),
        )
        with pytest.raises(ActionBlockedError) as exc_unauth:
            b_strict.execute(
                tool="ping",
                verb="read",
                resource="ping:1",
                caller_context=unauth,
                fn=lambda _e, _d: "no",
            )
        assert exc_unauth.value.decision.rule_id == "identity:unauthenticated-caller"

        # Valid authenticated CallerContext succeeds
        op_ctx = make_local_caller_context("operator")
        assert (
            b_strict.execute(
                tool="ping",
                verb="read",
                resource="ping:1",
                caller_context=op_ctx,
                fn=lambda _e, _d: "ok",
            )
            == "ok"
        )

    # 3. AppServices in EXTERNAL_PRODUCTION rejects missing CallerContext
    svc = AppServices(
        Boundary(policy=policy, receipt_store=ReceiptStore(tmp_path / "db" / "svc.db")),
        security_profile=SecurityProfile.EXTERNAL_PRODUCTION,
        checkpoint_anchor=anchor,
        key_ring=ring,
    )
    resp = svc.submit_crossing({"tool": "ping", "verb": "read", "resource": "ping:1"})
    assert resp["rule_id"] == "identity:unauthenticated-caller"
    assert resp["verdict"] == "deny"

    # 4. Attempted identity substitution (agent_id mismatch) is rejected
    restricted_ctx = CallerContext(
        principal_type=PrincipalType.AUTHENTICATED_AGENT,
        principal_id="agent-a",
        authenticated=True,
        trust_domain="remote",
        scopes=("crossings:propose", "crossings:execute"),
        allowed_agents=("agent-a",),
    )
    resp_sub = svc.submit_crossing(
        {"tool": "ping", "verb": "read", "resource": "ping:1", "agent_id": "agent-b"},
        caller_context=restricted_ctx,
    )
    assert resp_sub["verdict"] == "deny"
    assert resp_sub["code"] == "unauthorized_principal"
