"""Phase 11 Stage 11B Regression Tests: Approval Lifecycle Integrity (P10-REG-01)."""

from __future__ import annotations

import threading
import time
from pathlib import Path

from actentra import Boundary
from actentra_core.identity import CallerContext, PrincipalType
from actentra_core.policy import load_policy_yaml
from actentra_core.receipts import ReceiptStore
from actentra_gateway.services import AppServices

_POLICY = """
version: 1
policy_id: "p11-11b"
defaults:
  verdict: deny
rules:
  - id: ask-write
    match:
      tool: "fs.write"
    verdict: ask
"""


def _ctx(
    pid: str = "agent-1",
    *,
    ptype: PrincipalType = PrincipalType.AUTHENTICATED_AGENT,
    scopes: tuple[str, ...] = (
        "crossings:propose",
        "crossings:claim",
        "crossings:outcome",
        "crossings:execute",
    ),
    roles: tuple[str, ...] = (),
    tenant_id: str = "default",
) -> CallerContext:
    return CallerContext(
        principal_type=ptype,
        principal_id=pid,
        authenticated=True,
        trust_domain="gateway",
        scopes=scopes,
        allowed_agents=(pid,) if ptype == PrincipalType.AUTHENTICATED_AGENT else ("*",),
        roles=roles,
        tenant_id=tenant_id,
    )


def _submit_ask(svc: AppServices, tmp_path: Path, agent_ctx: CallerContext, name: str) -> str:
    res = svc.submit_crossing(
        {
            "tool": "fs.write",
            "verb": "write",
            "resource": f"path:{tmp_path / name}",
            "params": {"path": str(tmp_path / name), "content": "data"},
            "session_id": "s-1",
            "agent_id": agent_ctx.principal_id,
            "execute": False,
        },
        caller_context=agent_ctx,
    )
    return str(res["crossing_id"])


def test_11b_ask_approved_external_execution_success_and_failure_and_replay(tmp_path: Path) -> None:
    """Covers normal ASK external execution, success/failure outcomes, duplicate & replay."""
    store = ReceiptStore(tmp_path / "11b.db")
    svc = AppServices(Boundary(policy=load_policy_yaml(_POLICY), receipt_store=store))
    ag = _ctx("agent-1")
    ap = _ctx(
        "approver-1",
        ptype=PrincipalType.HUMAN_APPROVER,
        scopes=("crossings:approve", "crossings:read"),
        roles=("approver",),
    )

    # 1. Successful ASK external execution -> claim -> record_external_outcome("success")
    c1 = _submit_ask(svc, tmp_path, ag, "f1.txt")
    svc.resolve_approval(c1, approved=True, caller_context=ap)
    cl1 = svc.claim_crossing_for_execution(c1, caller_context=ag)
    assert "claim_id" in cl1
    out1 = svc.record_external_outcome(
        c1, status="success", claim_id=cl1["claim_id"], caller_context=ag
    )
    assert out1["status"] == "recorded"

    # Duplicate outcome & approval replay must both fail
    dup = svc.record_external_outcome(
        c1, status="success", claim_id=cl1["claim_id"], caller_context=ag
    )
    assert dup["code"] == "conflict"
    replay_claim = svc.claim_crossing_for_execution(c1, caller_context=ag)
    assert "error" in replay_claim

    # 2. Failed external execution -> claim -> record_external_outcome("failure")
    c2 = _submit_ask(svc, tmp_path, ag, "f2.txt")
    svc.resolve_approval(c2, approved=True, caller_context=ap)
    cl2 = svc.claim_crossing_for_execution(c2, caller_context=ag)
    out2 = svc.record_external_outcome(
        c2, status="failure", error="disk full", claim_id=cl2["claim_id"], caller_context=ag
    )
    assert out2["status"] == "recorded"
    assert store.get_outcome_receipt(c2) is not None
    assert store.get_outcome_receipt(c2).status == "failure"  # type: ignore[union-attr]


def test_11b_concurrent_claim_expired_frozen_invalid_claim_and_recovery(tmp_path: Path) -> None:
    """Covers concurrent approval consumption, expiry, freeze, invalid claim & crash recovery."""
    store = ReceiptStore(tmp_path / "11b_conc.db")
    svc = AppServices(Boundary(policy=load_policy_yaml(_POLICY), receipt_store=store))
    ag = _ctx("agent-1")
    ap = _ctx(
        "approver-1",
        ptype=PrincipalType.HUMAN_APPROVER,
        scopes=("crossings:approve", "crossings:read"),
        roles=("approver",),
    )

    # Concurrent claim race: only 1 succeeds
    c1 = _submit_ask(svc, tmp_path, ag, "race.txt")
    svc.resolve_approval(c1, approved=True, caller_context=ap)
    results: list[dict[str, object]] = []
    lock = threading.Lock()

    def _claim() -> None:
        r = svc.claim_crossing_for_execution(c1, caller_context=ag)
        with lock:
            results.append(r)

    threads = [threading.Thread(target=_claim) for _ in range(6)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert len([r for r in results if "claim_id" in r]) == 1

    # Invalid claim_id cannot record outcome for consumed approval
    bad_out = svc.record_external_outcome(
        c1, status="success", claim_id="fake-claim-id", caller_context=ag
    )
    assert bad_out["code"] == "not_permitted"

    # Crash recovery after claim without outcome: recover_system_state reconciles 'claimed'
    store.transition_action_state(c1, "claimed", actor_id="test")
    rec_state = store.recover_system_state()
    assert rec_state["actions_reconciled"] == 1
    assert store.get_action_lifecycle(c1).current_state == "reconciliation_required"  # type: ignore[union-attr]

    # Expired approval rejected
    c_exp = _submit_ask(svc, tmp_path, ag, "exp.txt")
    svc.resolve_approval(c_exp, approved=True, caller_context=ap)
    conn = store._connect()
    conn.execute(
        "UPDATE pending_approvals SET expires_at = ? WHERE crossing_id = ?;",
        (time.time() - 5, c_exp),
    )
    conn.commit()
    conn.close()
    assert "error" in svc.claim_crossing_for_execution(c_exp, caller_context=ag)

    # Frozen boundary rejects claim
    c_frz = _submit_ask(svc, tmp_path, ag, "frz.txt")
    svc.resolve_approval(c_frz, approved=True, caller_context=ap)
    svc.boundary.engine.freeze()
    frz_res = svc.claim_crossing_for_execution(c_frz, caller_context=ag)
    assert frz_res["code"] == "frozen"
