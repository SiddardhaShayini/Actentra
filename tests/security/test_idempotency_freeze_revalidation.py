"""Regression tests for Stage 2 P0: Idempotency Cache Security-State Revalidation."""

from __future__ import annotations

import threading
import time
from pathlib import Path

import pytest

from actentra import ActionBlockedError, Boundary
from actentra_core.identity import CallerContext, PrincipalType
from actentra_core.lifecycle import IdempotencyConflictError
from actentra_core.policy import load_policy_yaml
from actentra_core.receipts import ReceiptStore
from actentra_gateway.services import AppServices

_ALLOW_WRITE_POLICY = """
version: 1
policy_id: "idemp-allow"
defaults:
  verdict: deny
rules:
  - id: allow-write
    match:
      tool: "fs.write"
    verdict: allow
  - id: allow-read
    match:
      tool: "fs.read"
    verdict: allow
"""

_DENY_WRITE_POLICY = """
version: 1
policy_id: "idemp-deny"
defaults:
  verdict: deny
rules:
  - id: allow-read
    match:
      tool: "fs.read"
    verdict: allow
"""

_ASK_WRITE_POLICY = """
version: 1
policy_id: "idemp-ask"
defaults:
  verdict: deny
rules:
  - id: ask-write
    match:
      tool: "fs.write"
    verdict: ask
"""


def test_completed_idempotency_replay_blocked_when_frozen_and_restored_on_unfreeze(
    tmp_path: Path,
) -> None:
    """Original P0: freeze() blocks cached replay; unfreeze() restores idempotent cache hit."""
    store = ReceiptStore(tmp_path / "idemp.db")
    b = Boundary(policy=load_policy_yaml(_ALLOW_WRITE_POLICY), receipt_store=store)
    calls: list[int] = []
    target = tmp_path / "out.txt"

    def _write(_e: object, _d: object) -> dict[str, object]:
        calls.append(1)
        target.write_text("v1", encoding="utf-8")
        return {"written": True}

    r1 = b.run(
        tool="fs.write",
        verb="write",
        resource=f"path:{target}",
        params={"path": str(target), "content": "v1"},
        fn=_write,
        idempotency_key="k-freeze-1",
    )
    assert r1.allowed is True
    assert len(calls) == 1

    # Freeze boundary: exact replay must be denied (not return cached success)
    b.freeze()
    with pytest.raises(ActionBlockedError) as exc_info:
        b.run(
            tool="fs.write",
            verb="write",
            resource=f"path:{target}",
            params={"path": str(target), "content": "v1"},
            fn=_write,
            idempotency_key="k-freeze-1",
        )
    assert exc_info.value.decision.rule_id == "kill-switch:frozen"
    assert len(calls) == 1

    # Unfreeze boundary: authorized retry returns cached result without re-executing _write
    b.unfreeze()
    r3 = b.run(
        tool="fs.write",
        verb="write",
        resource=f"path:{target}",
        params={"path": str(target), "content": "v1"},
        fn=_write,
        idempotency_key="k-freeze-1",
    )
    assert r3.allowed is True
    assert r3.result == {"written": True}
    assert len(calls) == 1


def test_gateway_submit_crossing_blocks_cached_replay_when_frozen(tmp_path: Path) -> None:
    """Gateway AppServices.submit_crossing revalidates freeze state on cached completed hit."""
    store = ReceiptStore(tmp_path / "gw_idemp.db")
    b = Boundary(policy=load_policy_yaml(_ALLOW_WRITE_POLICY), receipt_store=store)
    svc = AppServices(b)
    svc.registry.register_fs(tmp_path)
    target = tmp_path / "gw.txt"
    payload = {
        "tool": "fs.write",
        "verb": "write",
        "resource": f"path:{target}",
        "params": {"path": str(target), "content": "hello"},
        "idempotency_key": "gw-k1",
        "execute": True,
    }
    res1 = svc.submit_crossing(payload, execute=True)
    assert res1["verdict"] == "allow"
    assert target.exists()

    b.freeze()
    res2 = svc.submit_crossing(payload, execute=True)
    assert res2["verdict"] == "deny"
    assert res2["rule_id"] == "kill-switch:frozen"
    assert res2["executed"] is False
    assert res2["cached"] is False


def test_policy_reload_more_restrictive_blocks_cached_replay(tmp_path: Path) -> None:
    """Reloading a stricter policy (DENY or ASK) blocks cached idempotency replay."""
    store = ReceiptStore(tmp_path / "reload.db")
    b = Boundary(policy=load_policy_yaml(_ALLOW_WRITE_POLICY), receipt_store=store)
    calls: list[int] = []
    target = tmp_path / "rel.txt"

    b.run(
        tool="fs.write",
        verb="write",
        resource=f"path:{target}",
        params={"path": str(target), "content": "v1"},
        fn=lambda _e, _d: calls.append(1) or "ok",
        idempotency_key="k-reload",
    )
    assert len(calls) == 1

    # Reload compatible policy: replay still succeeds without re-execution
    b.reload_policy(load_policy_yaml(_ALLOW_WRITE_POLICY))
    r_ok = b.run(
        tool="fs.write",
        verb="write",
        resource=f"path:{target}",
        params={"path": str(target), "content": "v1"},
        fn=lambda _e, _d: calls.append(1) or "ok",
        idempotency_key="k-reload",
    )
    assert r_ok.result == "ok"
    assert len(calls) == 1

    # Reload DENY policy: replay must fail closed
    b.reload_policy(load_policy_yaml(_DENY_WRITE_POLICY))
    with pytest.raises(ActionBlockedError):
        b.run(
            tool="fs.write",
            verb="write",
            resource=f"path:{target}",
            params={"path": str(target), "content": "v1"},
            fn=lambda _e, _d: calls.append(1) or "ok",
            idempotency_key="k-reload",
        )

    # Reload ASK policy: replay must not bypass newly required approval
    b.reload_policy(load_policy_yaml(_ASK_WRITE_POLICY))
    with pytest.raises(ActionBlockedError):
        b.run(
            tool="fs.write",
            verb="write",
            resource=f"path:{target}",
            params={"path": str(target), "content": "v1"},
            fn=lambda _e, _d: calls.append(1) or "ok",
            idempotency_key="k-reload",
        )
    assert len(calls) == 1


def test_different_principal_and_different_payload_and_expiry_and_concurrency(
    tmp_path: Path,
) -> None:
    """Covers principal isolation, canonical payload conflict, TTL expiry, and concurrent freeze."""
    store = ReceiptStore(tmp_path / "iso.db")
    b = Boundary(policy=load_policy_yaml(_ALLOW_WRITE_POLICY), receipt_store=store)
    p1 = CallerContext(
        principal_type=PrincipalType.AUTHENTICATED_AGENT,
        principal_id="agent-1",
        authenticated=True,
        trust_domain="gateway_agent",
        scopes=("crossings:propose", "crossings:execute"),
        allowed_agents=("*",),
    )
    p2 = CallerContext(
        principal_type=PrincipalType.AUTHENTICATED_AGENT,
        principal_id="agent-2",
        authenticated=True,
        trust_domain="gateway_agent",
        scopes=("crossings:propose", "crossings:execute"),
        allowed_agents=("*",),
    )
    target = tmp_path / "iso.txt"
    calls: list[str] = []

    b.run(
        tool="fs.write",
        verb="write",
        resource=f"path:{target}",
        params={"path": str(target), "content": "p1"},
        fn=lambda _e, _d: calls.append("p1") or "res-p1",
        caller_context=p1,
        idempotency_key="shared-key",
    )

    # Different principal does NOT get p1's cached result
    r_p2 = b.run(
        tool="fs.write",
        verb="write",
        resource=f"path:{target}",
        params={"path": str(target), "content": "p1"},
        fn=lambda _e, _d: calls.append("p2") or "res-p2",
        caller_context=p2,
        idempotency_key="shared-key",
    )
    assert r_p2.result == "res-p2"
    assert calls == ["p1", "p2"]

    # Same principal with different canonical payload fails with IdempotencyConflictError
    with pytest.raises(IdempotencyConflictError):
        b.run(
            tool="fs.write",
            verb="write",
            resource=f"path:{target}",
            params={"path": str(target), "content": "different-payload"},
            fn=lambda _e, _d: "never",
            caller_context=p1,
            idempotency_key="shared-key",
        )

    # Expired cache entry re-executes instead of returning stale result
    conn = store._connect()
    conn.execute(
        "UPDATE idempotency_records SET expires_at = ? WHERE principal_id = 'agent-1';",
        (time.time() - 10,),
    )
    conn.commit()
    conn.close()
    r_exp = b.run(
        tool="fs.write",
        verb="write",
        resource=f"path:{target}",
        params={"path": str(target), "content": "p1"},
        fn=lambda _e, _d: calls.append("p1-fresh") or "res-p1-fresh",
        caller_context=p1,
        idempotency_key="shared-key",
    )
    assert r_exp.result == "res-p1-fresh"

    # Concurrent replays while frozen must all be blocked
    b.freeze()
    blocked_count = 0
    lock = threading.Lock()

    def _replay() -> None:
        nonlocal blocked_count
        try:
            b.run(
                tool="fs.write",
                verb="write",
                resource=f"path:{target}",
                params={"path": str(target), "content": "p1"},
                fn=lambda _e, _d: "never",
                caller_context=p1,
                idempotency_key="shared-key",
            )
        except ActionBlockedError:
            with lock:
                blocked_count += 1

    threads = [threading.Thread(target=_replay) for _ in range(6)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert blocked_count == 6
