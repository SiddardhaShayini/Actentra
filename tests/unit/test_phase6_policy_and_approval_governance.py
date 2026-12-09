"""Phase 6 Checkpoint 5: Policy lifecycle, scoped precedence, and approval governance tests."""

from __future__ import annotations

from pathlib import Path

import pytest

from actentra.boundary import Boundary
from actentra_core.checkpoints import (
    FileCheckpointAnchor,
    KeyRecord,
    KeyRing,
    SecurityProfile,
    generate_ed25519_keypair,
)
from actentra_core.envelope import build_envelope
from actentra_core.identity import (
    CallerContext,
    EnterpriseRole,
    IdentitySecurityError,
    PrincipalType,
)
from actentra_core.policy import (
    PolicyValidationError,
    ScopedPolicyBinding,
    evaluate_scoped_policies,
    load_policy_yaml,
)
from actentra_core.receipts import ReceiptError, ReceiptStore
from actentra_core.verdict import Verdict
from actentra_gateway.services import AppServices, ExecutorRegistry

_BASE_POLICY = """
version: 1
policy_id: "gov-policy"
mode: "enforce"
defaults:
  verdict: "deny"
rules:
  - id: "allow-read"
    match:
      tool: "fs"
      verb: "read"
      resource: "path:**"
    verdict: "allow"
    reason: "Allow read"
  - id: "ask-write"
    match:
      tool: "fs"
      verb: "write"
      resource: "path:**"
    verdict: "ask"
    reason: "Require approval for write"
"""

_V2_POLICY = """
version: 1
policy_id: "gov-policy"
mode: "enforce"
defaults:
  verdict: "deny"
rules:
  - id: "allow-read-v2"
    match:
      tool: "fs"
      verb: "read"
      resource: "path:**"
    verdict: "allow"
    reason: "Allow read v2"
"""


def _make_services(tmp_path: Path) -> AppServices:
    db_path = tmp_path / "gov.db"
    policy = load_policy_yaml(_BASE_POLICY)
    reg = ExecutorRegistry()
    reg.register("fs", lambda tool, verb, resource, params: {"ok": True})
    _, pub_pem = generate_ed25519_keypair()
    key_ring = KeyRing(
        [
            KeyRecord(
                key_id="k1",
                public_key_pem=pub_pem,
                status="active",
                valid_from="2026-01-01T00:00:00Z",
            )
        ]
    )
    anchor = FileCheckpointAnchor(tmp_path / "anchor")
    boundary = Boundary(
        policy=policy,
        receipt_store=ReceiptStore(db_path),
        security_profile=SecurityProfile.CONTROLLED_PILOT,
    )
    return AppServices(
        boundary=boundary,
        executor_registry=reg,
        security_profile=SecurityProfile.CONTROLLED_PILOT,
        checkpoint_anchor=anchor,
        key_ring=key_ring,
    )


def _role_caller(
    principal_id: str,
    role: EnterpriseRole,
    *,
    tenant_id: str = "tenant-a",
) -> CallerContext:
    return CallerContext(
        principal_type=PrincipalType.HUMAN_OPERATOR,
        principal_id=principal_id,
        authenticated=True,
        trust_domain="enterprise",
        scopes=(),
        allowed_agents=(principal_id, "agent-1"),
        authenticated_principal_id=principal_id,
        tenant_id=tenant_id,
        roles=(role.value,),
    )


def test_policy_lifecycle_sod_concurrency_and_safe_rollback(tmp_path: Path) -> None:
    services = _make_services(tmp_path)
    pol_admin = _role_caller("pol-author", EnterpriseRole.POLICY_ADMIN)
    sec_admin = _role_caller("sec-approver", EnterpriseRole.SECURITY_ADMIN)

    # 1. Draft -> Validate -> Submit -> Approve (SoD) -> Activate
    v1 = services.create_policy_draft(yaml_text=_BASE_POLICY, caller_context=pol_admin)
    assert v1["status"] == "draft"

    # Cannot activate an unvalidated draft
    with pytest.raises(ReceiptError, match="Invalid policy lifecycle transition"):
        services.activate_policy_version(v1["version_id"], caller_context=sec_admin)

    v1_val = services.validate_policy_draft(v1["version_id"], caller_context=pol_admin)
    assert v1_val["status"] == "validated"
    v1_sub = services.submit_policy_for_approval(v1["version_id"], caller_context=pol_admin)
    assert v1_sub["status"] == "pending_approval"

    # Author cannot approve own policy (SoD)
    pol_author_with_approve = CallerContext(
        principal_type=PrincipalType.HUMAN_OPERATOR,
        principal_id="pol-author",
        authenticated=True,
        trust_domain="enterprise",
        scopes=("policies:approve",),
        authenticated_principal_id="pol-author",
        tenant_id="tenant-a",
    )
    with pytest.raises(IdentitySecurityError, match="separation of duties"):
        services.approve_policy_version(v1["version_id"], caller_context=pol_author_with_approve)

    v1_app = services.approve_policy_version(v1["version_id"], caller_context=sec_admin)
    assert v1_app["status"] == "approved"

    v1_act = services.activate_policy_version(
        v1["version_id"], expected_active_version_num=0, caller_context=sec_admin
    )
    assert v1_act["status"] == "active"

    # 2. Create and activate v2, testing optimistic concurrency guard
    v2 = services.create_policy_draft(yaml_text=_V2_POLICY, caller_context=pol_admin)
    services.validate_policy_draft(v2["version_id"], caller_context=pol_admin)
    services.submit_policy_for_approval(v2["version_id"], caller_context=pol_admin)
    services.approve_policy_version(v2["version_id"], caller_context=sec_admin)

    with pytest.raises(ReceiptError, match="Concurrent policy update conflict"):
        services.activate_policy_version(
            v2["version_id"], expected_active_version_num=99, caller_context=sec_admin
        )

    v2_act = services.activate_policy_version(
        v2["version_id"], expected_active_version_num=1, caller_context=sec_admin
    )
    assert v2_act["status"] == "active"
    assert (
        services.boundary.receipt_store.get_policy_version(v1["version_id"])["status"] == "retired"
    )

    # 3. Rollback to v1 succeeds; marking unsafe blocks future rollback/activation
    rb = services.rollback_policy_version(v1["version_id"], caller_context=sec_admin)
    assert rb["status"] == "active"

    services.mark_policy_unsafe(v2["version_id"], reason="buggy rule", caller_context=sec_admin)
    with pytest.raises(ReceiptError, match="Cannot roll back"):
        services.rollback_policy_version(v2["version_id"], caller_context=sec_admin)

    # Invalid YAML fails closed at validation
    bad = services.create_policy_draft(yaml_text="not: [valid: policy", caller_context=pol_admin)
    with pytest.raises(PolicyValidationError):
        services.validate_policy_draft(bad["version_id"], caller_context=pol_admin)


def test_scoped_policy_hierarchy_prevents_lower_level_override() -> None:
    org_policy = load_policy_yaml(
        """
version: 1
policy_id: "org-baseline"
mode: "enforce"
defaults:
  verdict: "deny"
rules:
  - id: "org-deny-exec"
    match:
      tool: "shell"
      verb: "exec"
    verdict: "deny"
    reason: "Org forbids shell exec"
"""
    )
    app_policy = load_policy_yaml(
        """
version: 1
policy_id: "app-permissive"
mode: "enforce"
defaults:
  verdict: "deny"
rules:
  - id: "app-allow-exec"
    match:
      tool: "shell"
      verb: "exec"
    verdict: "allow"
    reason: "App wants shell exec"
"""
    )
    env = build_envelope(
        tool="shell",
        verb="exec",
        resource="cmd:whoami",
        session_id="s1",
        agent_id="a1",
        tenant_id="tenant-a",
    )
    dec = evaluate_scoped_policies(
        env,
        [
            ScopedPolicyBinding(scope_level="application", scope_target="app-1", pack=app_policy),
            ScopedPolicyBinding(scope_level="organization", scope_target="org-1", pack=org_policy),
        ],
    )
    assert dec.verdict == Verdict.DENY
    assert "organization:org-1" in dec.rule_id


def test_approval_sod_revocation_and_quorum(tmp_path: Path) -> None:
    services = _make_services(tmp_path)
    dev = _role_caller("dev-requester", EnterpriseRole.DEVELOPER)
    op1 = _role_caller("op-1", EnterpriseRole.OPERATOR)
    op2 = _role_caller("op-2", EnterpriseRole.OPERATOR)
    sec = _role_caller("sec-1", EnterpriseRole.SECURITY_ADMIN)

    # Developer submits write crossing (ASK)
    resp = services.submit_crossing(
        {
            "tool": "fs",
            "verb": "write",
            "resource": f"path:{tmp_path / 'workspace' / 'out.txt'}",
            "session_id": "s1",
            "agent_id": "agent-1",
        },
        execute=False,
        caller_context=dev,
    )
    cid = resp["crossing_id"]

    # Requester cannot approve their own action even if holding crossings:approve
    dev_with_approve = CallerContext(
        principal_type=PrincipalType.HUMAN_OPERATOR,
        principal_id="dev-requester",
        authenticated=True,
        trust_domain="enterprise",
        scopes=("crossings:approve",),
        authenticated_principal_id="dev-requester",
        tenant_id="tenant-a",
    )
    self_res = services.resolve_approval(cid, approved=True, caller_context=dev_with_approve)
    assert "separation of duties" in self_res["error"]

    # Operator approves, then Security Admin revokes before execution
    ok_res = services.resolve_approval(cid, approved=True, caller_context=op1)
    assert ok_res["status"] == "approved"

    rev_res = services.revoke_approval(cid, reason="incident_hold", caller_context=sec)
    assert rev_res["revoked"] is True

    exec_after_rev = services.execute_approved_crossing(cid, caller_context=op1)
    assert "error" in exec_after_rev
    history = services.list_approval_decisions(cid, caller_context=sec)
    assert [h["decision"] for h in history] == ["approve", "revoke"]

    # Multi-approver quorum (required_approvals=2)
    env2 = build_envelope(
        tool="fs",
        verb="write",
        resource=f"path:{tmp_path / 'workspace' / 'quorum.txt'}",
        session_id="s1",
        agent_id="agent-1",
        tenant_id="tenant-a",
    )
    dec2 = services.boundary.engine.evaluate(env2, record_rate_limit=False)
    services.boundary.receipt_store.add_pending_approval(
        envelope=env2,
        decision=dec2,
        tenant_id="tenant-a",
        required_approvals=2,
        requester_id="dev-requester",
    )
    r1 = services.resolve_approval(env2.crossing_id, approved=True, caller_context=op1)
    assert r1["status"] == "pending"
    # Same approver voting twice does not satisfy quorum of 2 distinct approvers
    r1_dup = services.resolve_approval(env2.crossing_id, approved=True, caller_context=op1)
    assert r1_dup["status"] == "pending"
    r2 = services.resolve_approval(env2.crossing_id, approved=True, caller_context=op2)
    assert r2["status"] == "approved"
