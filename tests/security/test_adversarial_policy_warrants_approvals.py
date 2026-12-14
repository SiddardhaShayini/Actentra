"""Phase 7 Adversarial Security Tests — Classes B & D: Policy, Warrants, Approvals.

Tests policy enforcement bypasses, scoped policy gaps, reload side effects,
warrant timestamp handling, approval context-hash mismatches, and outcome reporting.
"""

from __future__ import annotations

from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519

from actentra.boundary import ActionBlockedError, Boundary
from actentra_core.envelope import build_envelope
from actentra_core.identity import CallerContext, PrincipalType
from actentra_core.policy import (
    PolicyEngine,
    PolicyValidationError,
    ScopedPolicyBinding,
    evaluate_scoped_policies,
    load_policy_yaml,
)
from actentra_core.receipts import ReceiptStore
from actentra_core.verdict import Verdict
from actentra_core.warrants import issue_warrant, verify_warrant
from actentra_gateway.services import AppServices


class TestPolicyWarrantsAndApprovals:
    """Adversarial tests for PolicyEngine, Warrants, and Approval lifecycle."""

    def test_invalid_policy_reload_preserves_last_known_good(self, tmp_path: Path) -> None:
        good_yaml = """
version: 1
policy_id: good-policy
mode: enforce
defaults:
  verdict: deny
  reason: default deny
rules:
  - id: allow-read
    match:
      tool: fs.read
      verb: read
    verdict: allow
"""
        boundary = Boundary.from_yaml(
            policy_yaml=good_yaml,
            receipts_db=tmp_path / "r.db",
            workspace_root=tmp_path,
        )
        with pytest.raises(PolicyValidationError):
            boundary.reload_policy(
                load_policy_yaml("version: 1\ndefaults:\n  verdict: allow\nrules: []\n")
            )
        assert boundary.engine.policy.policy_id == "good-policy"

    def test_reload_policy_preserves_persistent_budget_store(self, tmp_path: Path) -> None:
        """REMEDIATED F-10: Boundary.reload_policy() re-attaches receipt_store to budget_tracker."""
        yaml_with_budget = """
version: 1
policy_id: budget-policy
mode: enforce
defaults:
  verdict: deny
  reason: default deny
budgets:
  max_actions: 2
  principal_max_actions: 2
rules:
  - id: allow-read
    match:
      tool: fs.read
      verb: read
    verdict: allow
"""
        boundary = Boundary.from_yaml(
            policy_yaml=yaml_with_budget,
            receipts_db=tmp_path / "r.db",
            workspace_root=tmp_path,
        )
        assert boundary.engine.budget_tracker._receipt_store is not None
        boundary.reload_policy(load_policy_yaml(yaml_with_budget))
        assert boundary.engine.budget_tracker._receipt_store is boundary.receipt_store

    def test_evaluate_scoped_policies_preserves_rate_limits_with_engine_cache(
        self, tmp_path: Path
    ) -> None:
        """REMEDIATED F-09: evaluate_scoped_policies() preserves rate limits with engines cache."""
        yaml_rate = """
version: 1
policy_id: rate-policy
mode: enforce
defaults:
  verdict: deny
  reason: deny
limits:
  - id: one-per-min
    scope: session
    max_actions_per_minute: 1
rules:
  - id: allow-read
    match:
      tool: fs.read
      verb: read
    verdict: allow
"""
        pack = load_policy_yaml(yaml_rate)
        binding = ScopedPolicyBinding(scope_level="tenant", scope_target="t1", pack=pack)
        env = build_envelope(
            tool="fs.read",
            verb="read",
            resource=f"path:{(tmp_path / 'a.txt').as_posix()}",
            session_id="sess-1",
            agent_id="agent-1",
        )
        cache: dict[str, PolicyEngine] = {}
        d1 = evaluate_scoped_policies(env, [binding], engines=cache)
        d2 = evaluate_scoped_policies(env, [binding], engines=cache)
        assert d1.verdict == Verdict.ALLOW
        assert d2.verdict == Verdict.DENY

    def test_finding_verify_warrant_suppresses_malformed_current_time_and_rejects_naive(
        self,
        tmp_path: Path,
    ) -> None:
        """CONFIRMED FINDING: verify_warrant ignores bad current_time_iso & crashes on naive."""
        priv = ed25519.Ed25519PrivateKey.generate()
        priv_pem = priv.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
        pub_pem = priv.public_key().public_bytes(
            serialization.Encoding.PEM,
            serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        w = issue_warrant(
            privkey_pem=priv_pem,
            issuer_id="op-1",
            holder="agent-1",
            allowed_tools=("fs.read",),
            allowed_resources=(f"path:{tmp_path.as_posix()}/**",),
            max_uses=1,
            ttl_seconds=600.0,
        )
        ok, _ = verify_warrant(w, pub_pem, current_time_iso="not-a-timestamp")
        assert ok is False
        ok_naive, _ = verify_warrant(w, pub_pem, current_time_iso="2026-01-01T00:00:00")
        assert ok_naive is False

    def test_claim_crossing_consumes_approval_and_enforces_frozen(
        self, tmp_path: Path
    ) -> None:
        """REMEDIATED F-13: claim_crossing checks frozen and consumes approval atomically."""
        yaml_ask = """
version: 1
policy_id: ask-policy
mode: enforce
defaults:
  verdict: deny
  reason: deny
rules:
  - id: ask-write
    match:
      tool: fs.write
      verb: write
    verdict: ask
"""
        boundary = Boundary.from_yaml(
            policy_yaml=yaml_ask,
            receipts_db=tmp_path / "r.db",
            workspace_root=tmp_path,
        )
        services = AppServices(boundary)
        agent_ctx = CallerContext(
            principal_id="agent-1",
            principal_type=PrincipalType.AUTHENTICATED_AGENT,
            authenticated=True,
            trust_domain="token",
            scopes=("crossings:submit", "crossings:claim"),
            allowed_agents=("agent-1",),
        )
        op_ctx = CallerContext(
            principal_id="op-1",
            principal_type=PrincipalType.HUMAN_OPERATOR,
            authenticated=True,
            trust_domain="token",
            scopes=("approvals:resolve",),
            roles=("operator",),
        )
        sub = services.submit_crossing(
            {
                "tool": "fs.write",
                "verb": "write",
                "resource": f"path:{(tmp_path / 'a.txt').as_posix()}",
                "params": {"content": "hello"},
                "session_id": "sess-1",
                "agent_id": "agent-1",
                "execute": False,
            },
            caller_context=agent_ctx,
        )
        crossing_id = sub["crossing_id"]
        services.resolve_approval(
            crossing_id,
            approved=True,
            caller_context=op_ctx,
        )
        boundary.engine.freeze()
        frozen_resp = services.claim_crossing_for_execution(
            crossing_id,
            caller_context=agent_ctx,
        )
        assert frozen_resp.get("code") == "frozen"

        boundary.engine.unfreeze()
        claim = services.claim_crossing_for_execution(
            crossing_id,
            caller_context=agent_ctx,
        )
        assert claim.get("status") == "issued"
        pending = boundary.receipt_store.get_pending_approval(crossing_id)
        assert pending is not None
        assert pending.status == "consumed"

        # Replay claim on consumed approval fails
        replay = services.claim_crossing_for_execution(
            crossing_id,
            caller_context=agent_ctx,
        )
        assert replay.get("code") == "not_permitted"

    def test_record_external_outcome_fails_closed_on_policy_eval_error(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """REMEDIATED F-15: record_external_outcome fails closed if policy eval raises."""
        yaml_allow = """
version: 1
policy_id: p1
mode: enforce
defaults:
  verdict: deny
rules:
  - id: allow-write
    match:
      tool: fs.write
      verb: write
    verdict: allow
    constraints:
      require_postcondition: true
      postcondition: digest_match
"""
        boundary = Boundary.from_yaml(
            policy_yaml=yaml_allow,
            receipts_db=tmp_path / "r.db",
            workspace_root=tmp_path,
        )
        services = AppServices(boundary)
        sub = services.submit_crossing(
            {
                "tool": "fs.write",
                "verb": "write",
                "resource": f"path:{(tmp_path / 'a.txt').as_posix()}",
                "params": {"content": "hello"},
                "session_id": "sess-1",
                "agent_id": "agent-1",
                "execute": False,
            }
        )
        cid = sub["crossing_id"]
        claim = services.claim_crossing_for_execution(cid)
        monkeypatch.setattr(
            boundary.engine,
            "evaluate",
            lambda *a, **kw: (_ for _ in ()).throw(RuntimeError("eval crash")),
        )
        res = services.record_external_outcome(
            cid,
            claim_id=claim["claim_id"],
            status="success",
        )
        assert res.get("code") == "policy_evaluation_failed"

    def test_add_pending_approval_clears_prior_votes_in_quorum(
        self, tmp_path: Path
    ) -> None:
        """REMEDIATED F-14: add_pending_approval clears prior approval_decisions votes."""
        from actentra_core.verdict import Decision

        store = ReceiptStore(tmp_path / "r.db")
        env = build_envelope(
            tool="fs.write",
            verb="write",
            resource=f"path:{(tmp_path / 'a.txt').as_posix()}",
            session_id="sess-1",
            agent_id="agent-1",
            crossing_id="cross-q",
        )
        dec = Decision(
            verdict=Verdict.ASK,
            rule_id="ask-write",
            reason="need 2",
            policy_version="v1:test",
            canonical_hash=env.canonical_hash,
        )
        store.add_pending_approval(
            envelope=env,
            decision=dec,
            required_approvals=2,
            requester_id="agent-1",
        )
        res1 = store.resolve_pending_approval("cross-q", approved=True, approver_id="op-1")
        assert res1 is not None and res1.status == "pending"

        store.add_pending_approval(
            envelope=env,
            decision=dec,
            required_approvals=2,
            requester_id="agent-1",
        )
        res2 = store.resolve_pending_approval("cross-q", approved=True, approver_id="op-2")
        assert res2 is not None and res2.status == "pending"

    def test_kill_switch_blocks_non_read_execution(self, tmp_path: Path) -> None:
        yaml_allow = """
version: 1
policy_id: allow-write
mode: enforce
defaults:
  verdict: deny
  reason: deny
rules:
  - id: allow-write
    match:
      tool: fs.write
      verb: write
    verdict: allow
"""
        boundary = Boundary.from_yaml(
            policy_yaml=yaml_allow,
            receipts_db=tmp_path / "r.db",
            workspace_root=tmp_path,
        )
        boundary.engine.freeze()
        with pytest.raises(ActionBlockedError):
            boundary.execute(
                tool="fs.write",
                verb="write",
                resource=f"path:{(tmp_path / 'f.txt').as_posix()}",
                params={"content": "x"},
                fn=lambda _env, _dec: {"ok": True},
            )

    def test_mode_b_multi_tenant_scoped_policies_and_tenant_isolation(
        self, tmp_path: Path
    ) -> None:
        """Mode B end-to-end: scoped tenant policy does not leak across tenants."""
        from actentra_core.identity import CallerContext, PrincipalType
        from actentra_gateway.services import AppServices

        base_yaml = """
version: 1
policy_id: base-allow-read
mode: enforce
defaults:
  verdict: deny
  reason: Base policy denies all by default
rules:
  - id: allow-read-base
    match:
      tool: fs.read
      verb: read
    verdict: allow
"""
        tenant_a_yaml = """
version: 1
policy_id: tenant-a-deny-read
mode: enforce
defaults:
  verdict: deny
  reason: Tenant A denies fs.read
rules:
  - id: deny-read-a
    match:
      tool: fs.read
      verb: read
    verdict: deny
"""
        boundary = Boundary.from_yaml(
            policy_yaml=base_yaml,
            receipts_db=tmp_path / "receipts.db",
            workspace_root=tmp_path,
        )
        svc = AppServices(boundary)
        op_a = CallerContext(
            principal_id="op-a",
            principal_type=PrincipalType.HUMAN_OPERATOR,
            authenticated=True,
            trust_domain="test",
            tenant_id="tenant-a",
            roles=("policy_admin",),
            scopes=(
                "policies:write",
                "policies:submit",
                "policies:approve",
                "policies:activate",
            ),
            allowed_agents=("*",),
        )
        approver_a = CallerContext(
            principal_id="approver-a",
            principal_type=PrincipalType.HUMAN_OPERATOR,
            authenticated=True,
            trust_domain="test",
            tenant_id="tenant-a",
            roles=("security_approver",),
            scopes=("policies:approve",),
            allowed_agents=("*",),
        )
        draft = svc.create_policy_draft(
            yaml_text=tenant_a_yaml,
            scope_level="tenant",
            scope_target="tenant-a",
            caller_context=op_a,
        )
        svc.validate_policy_draft(draft["version_id"], caller_context=op_a)
        svc.submit_policy_for_approval(draft["version_id"], caller_context=op_a)
        svc.approve_policy_version(draft["version_id"], caller_context=approver_a)
        svc.activate_policy_version(draft["version_id"], caller_context=op_a)

        sample = tmp_path / "sample.txt"
        sample.write_text("ok", encoding="utf-8")

        caller_a = CallerContext(
            principal_id="agent-a",
            principal_type=PrincipalType.AUTHENTICATED_AGENT,
            authenticated=True,
            trust_domain="test",
            tenant_id="tenant-a",
            scopes=("crossings:propose", "crossings:execute"),
            allowed_agents=("agent-a",),
        )
        res_a = svc.submit_crossing(
            {
                "tool": "fs.read",
                "verb": "read",
                "resource": f"path:{sample.as_posix()}",
                "agent_id": "agent-a",
            },
            execute=False,
            caller_context=caller_a,
        )
        assert res_a["verdict"] == "deny"

        caller_b = CallerContext(
            principal_id="agent-b",
            principal_type=PrincipalType.AUTHENTICATED_AGENT,
            authenticated=True,
            trust_domain="test",
            tenant_id="tenant-b",
            scopes=("crossings:propose", "crossings:execute"),
            allowed_agents=("agent-b",),
        )
        res_b = svc.submit_crossing(
            {
                "tool": "fs.read",
                "verb": "read",
                "resource": f"path:{sample.as_posix()}",
                "agent_id": "agent-b",
            },
            execute=False,
            caller_context=caller_b,
        )
        assert res_b["verdict"] == "allow"
