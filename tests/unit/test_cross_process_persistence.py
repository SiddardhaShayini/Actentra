"""Cross-process approval, TTL, durable quota, and SQLite verification tests (Phase 2)."""

from __future__ import annotations

import multiprocessing
import sqlite3
import time
from pathlib import Path
from typing import Any

import pytest

from actentra import ActionBlockedError, Boundary
from actentra_core.policy import load_policy_yaml
from actentra_core.receipts import ReceiptStore, verify_log
from actentra_executors.fs import ExecutorError
from actentra_executors.sqlite import ScopedSQLiteExecutor, ScopedSQLiteTools
from actentra_gateway.services import AppServices, ExecutorRegistry


def _approval_policy_yaml() -> str:
    return """
version: 1
policy_id: cross-proc-policy
mode: enforce
defaults: { verdict: deny }
rules:
  - id: ask-fs-delete
    match: { tool: fs.delete, verb: delete, resource: "path:**" }
    verdict: ask
    reason: "Deletion requires human approval"
"""


def _quota_policy_yaml() -> str:
    return """
version: 1
policy_id: cross-proc-quota
mode: enforce
defaults: { verdict: deny }
budgets:
  max_actions: 2
  on_exceeded: deny
rules:
  - id: allow-read
    match: { tool: fs.read, verb: read, resource: "path:**" }
    verdict: allow
"""


def _worker_claim_and_execute(
    db_path_str: str,
    ws_path_str: str,
    crossing_id: str,
    barrier: Any,
    out_queue: Any,
) -> None:
    store = ReceiptStore(Path(db_path_str))
    policy = load_policy_yaml(_approval_policy_yaml())
    boundary = Boundary(policy=policy, receipt_store=store, session_id="cross-proc-sess")
    registry = ExecutorRegistry()
    registry.register_fs(Path(ws_path_str))
    services = AppServices(boundary, executor_registry=registry)

    barrier.wait(timeout=15)
    res = services.execute_approved_crossing(crossing_id)
    out_queue.put(res)


def _worker_resolve_expired(
    db_path_str: str,
    crossing_id: str,
    out_queue: Any,
) -> None:
    store = ReceiptStore(Path(db_path_str))
    policy = load_policy_yaml(_approval_policy_yaml())
    boundary = Boundary(policy=policy, receipt_store=store, session_id="ttl-sess")
    services = AppServices(boundary, approval_ttl_seconds=0.05)
    res = services.resolve_approval(crossing_id, approved=True)
    rec = store.get_pending_approval(crossing_id)
    out_queue.put({"res": res, "status": rec.status if rec else None})


def _worker_consume_quota(
    db_path_str: str,
    ws_path_str: str,
    out_queue: Any,
) -> None:
    store = ReceiptStore(Path(db_path_str))
    policy = load_policy_yaml(_quota_policy_yaml())
    boundary = Boundary(policy=policy, receipt_store=store, session_id="quota-sess")
    registry = ExecutorRegistry()
    registry.register_fs(Path(ws_path_str))
    boundary.register_fs(Path(ws_path_str))
    blocked = False
    try:
        boundary.run(
            tool="fs.read",
            verb="read",
            resource=f"path:{Path(ws_path_str).resolve().as_posix()}/item.txt",
        )
    except ActionBlockedError as exc:
        blocked = "budget:max-actions-exceeded" in exc.decision.rule_id
    out_queue.put({"blocked": blocked})


def test_cross_process_concurrent_approval_claim_executes_once(tmp_path: Path) -> None:
    ws = tmp_path / "ws"
    ws.mkdir()
    target = ws / "target.txt"
    target.write_text("delete-once", encoding="utf-8")
    db_path = tmp_path / "receipts.db"

    store = ReceiptStore(db_path)
    policy = load_policy_yaml(_approval_policy_yaml())
    boundary = Boundary(policy=policy, receipt_store=store, session_id="cross-proc-sess")
    registry = ExecutorRegistry()
    registry.register_fs(ws)
    services = AppServices(boundary, executor_registry=registry)

    sub = services.submit_crossing(
        {
            "tool": "fs.delete",
            "verb": "delete",
            "resource": f"path:{target.resolve().as_posix()}",
            "params": {"path": "target.txt"},
            "session_id": "cross-proc-sess",
        },
        execute=True,
    )
    cid = sub["crossing_id"]
    assert sub["verdict"] == "ask"
    approved = services.resolve_approval(cid, approved=True, execute=False)
    assert approved["status"] == "approved"

    ctx = multiprocessing.get_context("spawn")
    workers = 4
    barrier = ctx.Barrier(workers)
    out_q = ctx.Queue()
    procs = [
        ctx.Process(
            target=_worker_claim_and_execute,
            args=(str(db_path), str(ws), cid, barrier, out_q),
        )
        for _ in range(workers)
    ]
    for p in procs:
        p.start()
    for p in procs:
        p.join(timeout=20)
        assert p.exitcode == 0

    results = [out_q.get(timeout=5) for _ in range(workers)]
    successes = [r for r in results if r.get("status") == "success"]
    errors = [r for r in results if "error" in r]
    assert len(successes) == 1
    assert len(errors) == workers - 1
    assert not target.exists()
    assert verify_log(db_path, verify_envelopes=True).ok is True


def test_cross_process_approval_ttl_and_quota_persistence(tmp_path: Path) -> None:
    ws = tmp_path / "ws"
    ws.mkdir()
    (ws / "item.txt").write_text("hello", encoding="utf-8")

    # 1. TTL expiry across process boundary
    ttl_db = tmp_path / "ttl.db"
    store1 = ReceiptStore(ttl_db)
    boundary1 = Boundary(
        policy=load_policy_yaml(_approval_policy_yaml()),
        receipt_store=store1,
        session_id="ttl-sess",
    )
    services1 = AppServices(boundary1, approval_ttl_seconds=0.05)
    sub = services1.submit_crossing(
        {
            "tool": "fs.delete",
            "verb": "delete",
            "resource": f"path:{(ws / 'item.txt').resolve().as_posix()}",
            "params": {"path": "item.txt"},
            "session_id": "ttl-sess",
        }
    )
    cid = sub["crossing_id"]
    time.sleep(0.12)

    ctx = multiprocessing.get_context("spawn")
    q1 = ctx.Queue()
    p1 = ctx.Process(target=_worker_resolve_expired, args=(str(ttl_db), cid, q1))
    p1.start()
    p1.join(timeout=20)
    assert p1.exitcode == 0
    ttl_out = q1.get(timeout=5)
    assert "error" in ttl_out["res"]
    assert ttl_out["status"] == "expired"
    assert verify_log(ttl_db, verify_envelopes=True).ok is True

    # 2. Durable quota across process boundary
    quota_db = tmp_path / "quota.db"
    boundary_q = Boundary(
        policy=load_policy_yaml(_quota_policy_yaml()),
        receipt_store=ReceiptStore(quota_db),
        session_id="quota-sess",
    )
    boundary_q.register_fs(ws)
    res_path = f"path:{ws.resolve().as_posix()}/item.txt"
    assert boundary_q.run(tool="fs.read", verb="read", resource=res_path).result == "hello"
    assert boundary_q.run(tool="fs.read", verb="read", resource=res_path).result == "hello"

    q2 = ctx.Queue()
    p2 = ctx.Process(target=_worker_consume_quota, args=(str(quota_db), str(ws), q2))
    p2.start()
    p2.join(timeout=20)
    assert p2.exitcode == 0
    assert q2.get(timeout=5)["blocked"] is True
    assert verify_log(quota_db, verify_envelopes=True).ok is True


def test_resolve_pending_approval_enforces_expiry_atomically(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Reject expired rows in resolve_pending_approval even if cleanup is skipped."""
    db_path = tmp_path / "atomic_ttl.db"
    store = ReceiptStore(db_path)
    boundary = Boundary(
        policy=load_policy_yaml(_approval_policy_yaml()),
        receipt_store=store,
        session_id="atomic-ttl",
    )
    services = AppServices(boundary, approval_ttl_seconds=0.02)
    sub = services.submit_crossing(
        {
            "tool": "fs.delete",
            "verb": "delete",
            "resource": f"path:{(tmp_path / 'x.txt').resolve().as_posix()}",
            "params": {"path": "x.txt"},
            "session_id": "atomic-ttl",
        }
    )
    cid = sub["crossing_id"]
    time.sleep(0.05)

    monkeypatch.setattr(store, "cleanup_expired_approvals", lambda: 0)
    assert store.resolve_pending_approval(cid, approved=True) is None


def test_sqlite_posix_path_and_authorizer_security(tmp_path: Path) -> None:
    target_db = tmp_path / "app.db"
    conn = sqlite3.connect(target_db)
    try:
        conn.execute("CREATE TABLE notes (id INTEGER PRIMARY KEY, body TEXT);")
        conn.execute("INSERT INTO notes (id, body) VALUES (1, 'safe');")
        conn.commit()
    finally:
        conn.close()

    executor = ScopedSQLiteExecutor(target_db, read_only=True)
    receipts_db = tmp_path / "receipts.db"
    policy = load_policy_yaml(
        f"""
version: 1
defaults: {{ verdict: deny }}
rules:
  - id: allow-sql
    match: {{ tool: sql.execute, resource: "{executor.resource_id}*" }}
    verdict: allow
    constraints:
      read_only: true
      allowed_tables: [notes]
"""
    )
    boundary = Boundary(policy=policy, receipt_store=ReceiptStore(receipts_db))
    tools = ScopedSQLiteTools(boundary, executor)

    res = tools.query("SELECT id, body FROM notes;", table="notes")
    assert res["rows"] == [[1, "safe"]]

    for bad_sql in (
        "ATTACH DATABASE 'other.db' AS ext;",
        "PRAGMA table_info(notes);",
        "INSERT INTO notes (id, body) VALUES (2, 'bad');",
        "SELECT 1; SELECT 2;",
    ):
        with pytest.raises(ExecutorError):
            tools.query(bad_sql, table="notes")

    assert verify_log(receipts_db, verify_envelopes=True).ok is True
