"""Phase 6 Checkpoint 3: Multi-tenant isolation and cross-tenant adversarial tests."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest

from actentra.boundary import Boundary
from actentra_core.adapters import AdapterRequest, AdapterValidationError, normalize_adapter_request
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
    DelegationRegistry,
    IdentitySecurityError,
    PrincipalType,
    issue_signed_principal_token,
    resolve_http_caller_context,
)
from actentra_core.ipc import IPCAuthError, WorkerExecutionRequest, generate_ipc_nonce
from actentra_core.policy import load_policy_yaml
from actentra_core.receipts import ReceiptStore, verify_log
from actentra_core.verdict import Decision, Verdict
from actentra_gateway.protocol import GatewayProtocolError, parse_gateway_request
from actentra_gateway.services import AppServices, ExecutorRegistry
from actentra_gateway.worker import WorkerRuntime

_POLICY_YAML = """
version: 1
policy_id: "tenant-test-policy"
mode: "enforce"
defaults:
  verdict: "deny"
rules:
  - id: "allow-fs-read"
    match:
      tool: "fs"
      verb: "read"
      resource: "path:**"
    verdict: "allow"
    reason: "Allow workspace reads"
  - id: "ask-fs-write"
    match:
      tool: "fs"
      verb: "write"
      resource: "path:**"
    verdict: "ask"
    reason: "Require approval for writes"
"""


def _make_services(tmp_path: Path) -> AppServices:
    db_path = tmp_path / "tenant_test.db"
    policy = load_policy_yaml(_POLICY_YAML)
    reg = ExecutorRegistry()
    reg.register("fs", lambda tool, verb, resource, params: {"ok": True, "resource": resource})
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


def _tenant_caller(
    principal_id: str,
    tenant_id: str,
    *,
    principal_type: PrincipalType = PrincipalType.AUTHENTICATED_OPERATOR,
    scopes: tuple[str, ...] = (
        "crossings:submit",
        "crossings:propose",
        "crossings:read",
        "crossings:approve",
        "crossings:execute",
        "approvals:read",
        "approvals:write",
        "receipts:read",
        "sessions:create",
        "sessions:read",
        "sessions:revoke",
        "leases:acquire",
        "leases:read",
        "leases:release",
    ),
) -> CallerContext:
    return CallerContext(
        principal_type=principal_type,
        principal_id=principal_id,
        authenticated=True,
        trust_domain="enterprise",
        scopes=scopes,
        allowed_agents=(principal_id, "agent-a", "agent-b"),
        authenticated_principal_id=principal_id,
        tenant_id=tenant_id,
    )


def test_cross_tenant_isolation_across_receipts_approvals_sessions_and_leases(
    tmp_path: Path,
) -> None:
    services = _make_services(tmp_path)
    caller_a = _tenant_caller("admin-a", "tenant-a")
    caller_b = _tenant_caller("admin-b", "tenant-b")

    # Tenant A creates session, lease, and an ASK crossing
    sess_a = services.create_session(
        principal_id="admin-a",
        session_id="sess-a-1",
        caller_context=caller_a,
    )
    assert sess_a["tenant_id"] == "tenant-a"

    lease_a = services.acquire_resource_lease(
        f"path:{tmp_path / 'workspace' / 'file.txt'}",
        owner_agent_id="agent-a",
        session_id="sess-a-1",
        caller_context=caller_a,
    )
    assert lease_a["status"] == "acquired"
    lease_id = lease_a["lease"]["lease_id"]

    # Read crossing (allowed) -> receipt in tenant-a
    read_resp = services.submit_crossing(
        {
            "tool": "fs",
            "verb": "read",
            "resource": f"path:{tmp_path / 'workspace' / 'file.txt'}",
            "session_id": "sess-a-1",
            "agent_id": "agent-a",
        },
        execute=True,
        caller_context=caller_a,
    )
    assert read_resp["verdict"] == "allow"
    assert isinstance(read_resp["crossing_id"], str) and len(read_resp["crossing_id"]) > 0

    # Write crossing (ask) -> pending approval in tenant-a
    ask_resp = services.submit_crossing(
        {
            "tool": "fs",
            "verb": "write",
            "resource": f"path:{tmp_path / 'workspace' / 'file.txt'}",
            "session_id": "sess-a-1",
            "agent_id": "agent-a",
        },
        execute=False,
        caller_context=caller_a,
    )
    assert ask_resp["verdict"] == "ask"
    crossing_id = ask_resp["crossing_id"]

    # Even though caller_b is an authenticated operator in tenant-b,
    # caller_b MUST NOT see or mutate any of tenant-a's objects
    assert services.query_receipts(caller_context=caller_b)["total_count"] == 0
    assert services.list_pending_approvals(caller_context=caller_b) == []
    assert services.get_pending_approval(crossing_id, caller_context=caller_b) is None
    assert services.get_crossing(crossing_id, caller_context=caller_b) is None
    assert services.get_action_lifecycle(crossing_id, caller_context=caller_b) is None
    assert services.list_action_transitions(crossing_id, caller_context=caller_b) == []
    assert services.get_session("sess-a-1", caller_context=caller_b) is None
    assert services.list_sessions(caller_context=caller_b) == []
    assert services.revoke_session("sess-a-1", caller_context=caller_b) is False
    assert services.get_resource_lease(lease_id, caller_context=caller_b) is None
    assert services.list_resource_leases(caller_context=caller_b) == []
    assert (
        services.release_resource_lease(
            lease_id, owner_agent_id="agent-a", caller_context=caller_b
        )["released"]
        is False
    )

    # Cross-tenant approval resolution & execution fail closed
    resolve_b = services.resolve_approval(
        crossing_id, approved=True, execute=True, caller_context=caller_b
    )
    assert "error" in resolve_b
    exec_b = services.execute_approved_crossing(crossing_id, caller_context=caller_b)
    assert "error" in exec_b

    # Tenant A still sees its own records and hash chain verifies cleanly
    assert services.query_receipts(caller_context=caller_a)["total_count"] >= 2
    assert len(services.list_pending_approvals(caller_context=caller_a)) == 1
    vr = verify_log(tmp_path / "tenant_test.db", verify_envelopes=True)
    assert vr.ok is True


def test_tenant_identity_substitution_rejected_across_protocol_adapter_and_services(
    tmp_path: Path,
) -> None:
    services = _make_services(tmp_path)
    caller_a = _tenant_caller(
        "agent-a", "tenant-a", principal_type=PrincipalType.AUTHENTICATED_AGENT
    )

    # 1. AppServices rejects agent-supplied tenant_id mismatch
    res_path = f"path:{tmp_path / 'workspace' / 'file.txt'}"
    resp = services.submit_crossing(
        {
            "tool": "fs",
            "verb": "read",
            "resource": res_path,
            "session_id": "sess-1",
            "agent_id": "agent-a",
            "tenant_id": "tenant-b",
        },
        execute=True,
        caller_context=caller_a,
    )
    assert resp["rule_id"] == "kernel:tenant-unauthorized"
    assert resp.get("executed", False) is False

    # 2. AdapterRequest rejects tenant_id mismatch against caller_context
    req = AdapterRequest(
        adapter_id="test",
        adapter_version="1.0",
        source_protocol="test",
        call_id="call-1",
        session_id="sess-1",
        agent_id="agent-a",
        tool="fs",
        verb="read",
        resource=res_path,
        params={},
        caller_context=caller_a,
        tenant_id="tenant-b",
    )
    with pytest.raises(AdapterValidationError, match="Cross-tenant access denied"):
        normalize_adapter_request(req)

    # 3. GatewayProtocol v1 rejects agent.tenant_id spoofing
    raw_proto: dict[str, Any] = {
        "protocol_version": "1",
        "request_id": "req-1",
        "session_id": "sess-1",
        "execute": True,
        "adapter": {"id": "test", "version": "1.0", "source_protocol": "http"},
        "agent": {"id": "agent-a", "tenant_id": "tenant-b"},
        "action": {
            "tool": "fs",
            "verb": "read",
            "resource": res_path,
            "params": {},
        },
    }
    with pytest.raises(
        GatewayProtocolError, match="Unknown field 'tenant_id'|Tenant substitution rejected"
    ):
        parse_gateway_request(raw_proto, caller_context=caller_a)


def test_signed_token_binds_tenant_id_and_cross_tenant_delegation_denied() -> None:
    secret = b"0123456789abcdef0123456789abcdef"
    tok = issue_signed_principal_token(
        principal_id="svc-alpha",
        principal_type=PrincipalType.SERVICE,
        issuer="auth.enterprise",
        tenant_id="tenant-alpha",
        scopes=("crossings:submit", "delegations:create"),
        allowed_agents=("svc-alpha", "agent-alpha", "agent-beta"),
        hmac_secret=secret,
    )
    ctx = resolve_http_caller_context(
        headers={"authorization": f"Bearer {tok}"},
        token_hmac_secret=secret,
        expected_token_issuer="auth.enterprise",
    )
    assert ctx.tenant_id == "tenant-alpha"

    reg = DelegationRegistry()
    with pytest.raises(IdentitySecurityError, match="Cross-tenant delegation denied"):
        reg.register_grant(
            delegator=ctx,
            delegatee_id="agent-beta",
            allowed_agents=("agent-beta",),
            scopes=("crossings:submit",),
            tenant_id="tenant-beta",
        )

    # Same-tenant grant succeeds, but cannot be validated for a different tenant
    grant = reg.register_grant(
        delegator=ctx,
        delegatee_id="agent-alpha",
        allowed_agents=("agent-alpha",),
        scopes=("crossings:submit",),
    )
    with pytest.raises(IdentitySecurityError, match="Cross-tenant delegation denied"):
        reg.validate_grant_binding(
            grant,
            authenticated_delegatee_id="agent-alpha",
            expected_tenant_id="tenant-beta",
        )


def test_worker_runtime_rejects_tenant_id_tampering(tmp_path: Path) -> None:
    ipc_key = b"0123456789abcdef0123456789abcdef"
    env = build_envelope(
        tool="fs",
        verb="read",
        resource=f"path:{tmp_path / 'workspace' / 'readme.md'}",
        session_id="s1",
        agent_id="a1",
        tenant_id="tenant-a",
    )
    dec = Decision(
        verdict=Verdict.ALLOW,
        rule_id="allow-fs-read",
        reason="ok",
        policy_version="1",
        canonical_hash=env.canonical_hash,
    )
    sec_ctx = {"tenant_id": "tenant-b"}  # Tampered relative to envelope
    req_obj = WorkerExecutionRequest(
        request_id="req-1",
        worker_id="w1",
        broker_id="b1",
        claim_id="c1",
        crossing_id=env.crossing_id,
        session_id=env.session_id,
        canonical_hash=env.canonical_hash,
        approval_context_hash="0" * 64,
        envelope=env.to_dict(),
        decision=dec.to_dict(),
        allowed_tools=("fs",),
        scoped_secrets={},
        security_context=sec_ctx,
        issued_at=1e12,
        expires_at=1e13,
        nonce=generate_ipc_nonce(),
    )
    req_dict = req_obj.signed_dict(ipc_key)
    runtime = WorkerRuntime(
        worker_id="w1",
        broker_id="b1",
        ipc_key=ipc_key,
        allowed_tools=("fs",),
        workspace_root=tmp_path,
    )
    with pytest.raises(IPCAuthError):
        runtime.handle_request_dict(req_dict)


def test_receipt_store_tenant_registry_and_legacy_default_migration(tmp_path: Path) -> None:
    store = ReceiptStore(tmp_path / "tenants.db")
    tenants = store.list_tenants()
    assert any(t["tenant_id"] == "default" for t in tenants)
    created = store.create_tenant("tenant-acme", display_name="Acme Corp", created_by="platform")
    assert created["tenant_id"] == "tenant-acme"
    fetched = store.get_tenant("tenant-acme")
    assert fetched is not None and fetched["display_name"] == "Acme Corp"
