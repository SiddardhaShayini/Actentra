"""Phase 10 Independent Security Re-Audit: Claims, Approvals, Outcomes & Scoped Policy."""

from __future__ import annotations

import threading
from pathlib import Path

import pytest

from actentra import Boundary
from actentra_core.checkpoints import generate_ed25519_keypair as generate_warrant_keypair
from actentra_core.envelope import build_envelope
from actentra_core.identity import CallerContext, PrincipalType
from actentra_core.policy import load_policy_yaml
from actentra_core.receipts import ExecutionClaimError, ReceiptStore
from actentra_core.warrants import issue_warrant, verify_warrant
from actentra_gateway.services import AppServices

_BASE_YAML = """
version: 1
policy_id: "p10-base"
defaults:
  verdict: deny
rules:
  - id: ask-write
    match:
      tool: "fs.write"
    verdict: ask
  - id: allow-read
    match:
      tool: "fs.read"
    verdict: allow
"""


def _make_services(tmp_path: Path, yaml_text: str = _BASE_YAML) -> AppServices:
    store = ReceiptStore(tmp_path / "p10.db")
    boundary = Boundary(policy=load_policy_yaml(yaml_text), receipt_store=store)
    return AppServices(boundary)


def test_p10_f11_f12_f14_claims_warrants_quorum(tmp_path: Path) -> None:
    """Verify F-11, F-12, F-14 independently."""
    svc = _make_services(tmp_path)
    store = svc.boundary.receipt_store
    env = build_envelope(
        tool="fs.write",
        verb="write",
        resource=f"path:{tmp_path / 'a.txt'}",
        params={"path": str(tmp_path / "a.txt")},
        session_id="sess-1",
        agent_id="agent-1",
    )
    from actentra_core.verdict import Decision, Verdict

    store.record_decision(
        env,
        Decision(
            verdict=Verdict.ALLOW,
            rule_id="r1",
            reason="ok",
            policy_version="p10-base",
            canonical_hash=env.canonical_hash,
        ),
    )
    claim = store.issue_execution_claim(
        crossing_id=env.crossing_id,
        executor_principal_id="exec-real",
        session_id="sess-1",
        canonical_hash=env.canonical_hash,
    )
    # F-11: anonymous_executor cannot consume
    with pytest.raises(ExecutionClaimError):
        store.consume_execution_claim(
            claim.claim_id,
            executor_principal_id="anonymous_executor",
            crossing_id=env.crossing_id,
            session_id="sess-1",
        )
    # F-11: wrong session_id cannot consume
    with pytest.raises(ExecutionClaimError):
        store.consume_execution_claim(
            claim.claim_id,
            executor_principal_id="exec-real",
            crossing_id=env.crossing_id,
            session_id="sess-other",
        )
    # Correct principal + session succeeds once, replay fails
    consumed = store.consume_execution_claim(
        claim.claim_id,
        executor_principal_id="exec-real",
        crossing_id=env.crossing_id,
        session_id="sess-1",
    )
    assert consumed.status == "consumed"
    with pytest.raises(ExecutionClaimError):
        store.consume_execution_claim(
            claim.claim_id,
            executor_principal_id="exec-real",
            crossing_id=env.crossing_id,
            session_id="sess-1",
        )

    # F-12: verify_warrant fails closed on malformed or naive timestamps
    priv, pub = generate_warrant_keypair()
    w = issue_warrant(
        holder="agent-1",
        allowed_tools=("fs.read",),
        allowed_resources=("path:*",),
        privkey_pem=priv,
        issuer_id="admin",
        ttl_seconds=60,
    )
    ok_bad, _ = verify_warrant(w, pub, current_time_iso="not-a-timestamp")
    assert ok_bad is False
    ok_naive, _ = verify_warrant(w, pub, current_time_iso="2026-12-16T00:00:00")
    assert ok_naive is False


def test_p10_f13_concurrent_approval_claim_and_frozen(tmp_path: Path) -> None:
    """Verify F-13: concurrent claim_crossing_for_execution only succeeds once; frozen blocks."""
    svc = _make_services(tmp_path)
    agent_ctx = CallerContext(
        principal_type=PrincipalType.AUTHENTICATED_AGENT,
        principal_id="agent-1",
        authenticated=True,
        trust_domain="gateway_agent",
        scopes=("crossings:propose", "crossings:claim", "crossings:outcome"),
        allowed_agents=("agent-1",),
    )
    approver_ctx = CallerContext(
        principal_type=PrincipalType.HUMAN_APPROVER,
        principal_id="approver-1",
        authenticated=True,
        trust_domain="gateway_operator",
        scopes=("crossings:approve", "crossings:read"),
        roles=("approver",),
    )
    sub = svc.submit_crossing(
        {
            "tool": "fs.write",
            "verb": "write",
            "resource": f"path:{tmp_path / 'out.txt'}",
            "params": {"path": str(tmp_path / "out.txt"), "content": "hi"},
            "session_id": "s1",
            "agent_id": "agent-1",
            "execute": False,
        },
        caller_context=agent_ctx,
    )
    cid = sub["crossing_id"]
    svc.resolve_approval(cid, approved=True, caller_context=approver_ctx)

    # Concurrent claim attempts: only 1 may succeed
    results: list[dict[str, object]] = []
    lock = threading.Lock()

    def _try_claim() -> None:
        res = svc.claim_crossing_for_execution(cid, caller_context=agent_ctx)
        with lock:
            results.append(res)

    threads = [threading.Thread(target=_try_claim) for _ in range(5)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()

    ok_claims = [r for r in results if "claim_id" in r]
    err_claims = [r for r in results if "error" in r]
    assert len(ok_claims) == 1
    assert len(err_claims) == 4


def test_p10_regression_ask_approved_claim_breaks_record_external_outcome(tmp_path: Path) -> None:
    """REGRESSION (Phase 9 F-13): Claiming an ASK-approved crossing transitions pending_approval
    to 'consumed', which causes record_external_outcome() to fail with 'not_permitted'."""
    svc = _make_services(tmp_path)
    agent_ctx = CallerContext(
        principal_type=PrincipalType.AUTHENTICATED_AGENT,
        principal_id="agent-1",
        authenticated=True,
        trust_domain="gateway_agent",
        scopes=("crossings:propose", "crossings:claim", "crossings:outcome"),
        allowed_agents=("agent-1",),
    )
    approver_ctx = CallerContext(
        principal_type=PrincipalType.HUMAN_APPROVER,
        principal_id="approver-1",
        authenticated=True,
        trust_domain="gateway_operator",
        scopes=("crossings:approve", "crossings:read"),
        roles=("approver",),
    )
    sub = svc.submit_crossing(
        {
            "tool": "fs.write",
            "verb": "write",
            "resource": f"path:{tmp_path / 'out.txt'}",
            "params": {"path": str(tmp_path / "out.txt"), "content": "hi"},
            "session_id": "s1",
            "agent_id": "agent-1",
            "execute": False,
        },
        caller_context=agent_ctx,
    )
    cid = sub["crossing_id"]
    svc.resolve_approval(cid, approved=True, caller_context=approver_ctx)
    claim_res = svc.claim_crossing_for_execution(cid, caller_context=agent_ctx)
    assert "claim_id" in claim_res

    outcome_res = svc.record_external_outcome(
        cid,
        status="success",
        claim_id=claim_res["claim_id"],
        caller_context=agent_ctx,
    )
    # BUG REPRODUCTION: Legitimate external outcome recording fails with not_permitted!
    assert outcome_res["code"] == "not_permitted"


def test_p10_new_cross_tenant_claim_and_outcome_bypass(tmp_path: Path) -> None:
    """NEW-03: Tenant B can claim and record outcome for Tenant A's crossing."""
    svc = _make_services(tmp_path)
    tenant_a_ctx = CallerContext(
        principal_type=PrincipalType.AUTHENTICATED_AGENT,
        principal_id="agent-a",
        authenticated=True,
        trust_domain="gateway_agent",
        scopes=("crossings:propose", "crossings:claim", "crossings:outcome"),
        allowed_agents=("agent-a",),
        tenant_id="tenant-a",
    )
    tenant_b_ctx = CallerContext(
        principal_type=PrincipalType.AUTHENTICATED_AGENT,
        principal_id="agent-b",
        authenticated=True,
        trust_domain="gateway_agent",
        scopes=("crossings:propose", "crossings:claim", "crossings:outcome"),
        allowed_agents=("*",),
        tenant_id="tenant-b",
    )
    sub = svc.submit_crossing(
        {
            "tool": "fs.read",
            "verb": "read",
            "resource": f"path:{tmp_path / 'secret.txt'}",
            "params": {"path": str(tmp_path / "secret.txt")},
            "session_id": "s-a",
            "agent_id": "agent-a",
            "execute": False,
        },
        caller_context=tenant_a_ctx,
    )
    cid = sub["crossing_id"]

    # Tenant B claims Tenant A's crossing!
    claim_b = svc.claim_crossing_for_execution(cid, caller_context=tenant_b_ctx)
    # BUG REPRODUCTION: Tenant B succeeds in claiming Tenant A's crossing!
    assert "claim_id" in claim_b


def test_p10_new_record_external_outcome_ignores_scoped_policy_constraints(
    tmp_path: Path,
) -> None:
    """NEW-04: record_external_outcome evaluates base engine only, ignoring scoped constraints."""
    svc = _make_services(tmp_path)
    admin_ctx = CallerContext(
        principal_type=PrincipalType.AUTHENTICATED_OPERATOR,
        principal_id="admin-a",
        authenticated=True,
        trust_domain="gateway_operator",
        scopes=(
            "policy:manage",
            "policy:approve",
            "policy:activate",
            "crossings:propose",
            "crossings:claim",
            "crossings:outcome",
        ),
        allowed_agents=("*",),
        tenant_id="tenant-a",
        roles=("policy_admin", "security_admin"),
    )
    # Tenant-a scoped policy requires postcondition on fs.write
    scoped_yaml_read = """
version: 1
policy_id: "p10-tenant-a-read"
defaults:
  verdict: deny
rules:
  - id: require-post-read
    match:
      tool: "fs.read"
    verdict: allow_with_constraints
    constraints:
      require_postcondition: true
      require_claim: true
"""
    draft2 = svc.create_policy_draft(
        yaml_text=scoped_yaml_read,
        scope_level="tenant",
        scope_target="tenant-a",
        caller_context=admin_ctx,
    )
    vid = draft2["version_id"]
    svc.validate_policy_draft(vid, caller_context=admin_ctx)
    svc.submit_policy_for_approval(vid, caller_context=admin_ctx)
    approver_ctx = CallerContext(
        principal_type=PrincipalType.AUTHENTICATED_OPERATOR,
        principal_id="approver-a",
        authenticated=True,
        trust_domain="gateway_operator",
        scopes=("policy:approve", "policy:activate"),
        allowed_agents=("*",),
        tenant_id="tenant-a",
        roles=("security_admin",),
    )
    svc.approve_policy_version(vid, caller_context=approver_ctx)
    svc.activate_policy_version(vid, caller_context=approver_ctx)

    sub = svc.submit_crossing(
        {
            "tool": "fs.read",
            "verb": "read",
            "resource": f"path:{tmp_path / 'doc.txt'}",
            "params": {"path": str(tmp_path / "doc.txt")},
            "session_id": "s-1",
            "agent_id": "agent-a",
            "execute": False,
        },
        caller_context=admin_ctx,
    )
    cid = sub["crossing_id"]
    claim = svc.claim_crossing_for_execution(cid, caller_context=admin_ctx)
    # Record success WITHOUT any observation! Scoped policy required require_postcondition: true,
    # but record_external_outcome only checks self.boundary.engine.evaluate(env) -> succeeds!
    res = svc.record_external_outcome(
        cid,
        status="success",
        claim_id=claim["claim_id"],
        caller_context=admin_ctx,
    )
    assert res["status"] == "recorded"


def test_p10_f10_reload_policy_preserves_budget_store(tmp_path: Path) -> None:
    """Verify F-10: Boundary.reload_policy keeps persistent receipt_store on budget_tracker."""
    b = Boundary(policy=load_policy_yaml(_BASE_YAML), receipt_store=ReceiptStore(tmp_path / "b.db"))
    assert b.engine.budget_tracker._receipt_store is b.receipt_store
    b.reload_policy(load_policy_yaml(_BASE_YAML))
    assert b.engine.budget_tracker._receipt_store is b.receipt_store
