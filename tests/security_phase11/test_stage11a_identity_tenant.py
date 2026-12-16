"""Phase 11 Stage 11A Regression Tests: Identity, mTLS, Delegation & Tenant Isolation."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from actentra import Boundary
from actentra_core.identity import (
    CallerContext,
    CertificateIdentity,
    CertificatePrincipalBinding,
    DelegationRegistry,
    IdentitySecurityError,
    MTLSPrincipalRegistry,
    PrincipalType,
    resolve_http_caller_context,
)
from actentra_core.policy import load_policy_yaml
from actentra_core.receipts import ReceiptStore
from actentra_gateway.services import AppServices

_POLICY = """
version: 1
policy_id: "p11-11a"
defaults:
  verdict: deny
rules:
  - id: allow-read
    match:
      tool: "fs.read"
    verdict: allow
  - id: ask-write
    match:
      tool: "fs.write"
    verdict: ask
"""


def _cert(fp: str, cn: str) -> CertificateIdentity:
    now = datetime.now(UTC)
    return CertificateIdentity(
        sha256_fingerprint=f"sha256:{fp}",
        subject_cn=cn,
        san_uris=(f"spiffe://actentra.local/{cn}",),
        san_dns=(),
        issuer_cn="Actentra-CA",
        issuer_dn="CN=Actentra-CA",
        serial_number="2001",
        not_valid_before=now - timedelta(hours=1),
        not_valid_after=now + timedelta(hours=1),
    )


def test_11a_mtls_all_paths_preserve_tenant_and_reject_org_mismatch() -> None:
    """NEW-01: Pure mTLS, shared-token+mTLS, and token_principals+mTLS all preserve tenant/org."""
    reg = MTLSPrincipalRegistry()
    fp = "11" * 32
    reg.register_binding(
        CertificatePrincipalBinding(
            principal_id="svc-1",
            principal_type=PrincipalType.AUTHENTICATED_AGENT,
            fingerprints=(fp,),
            scopes=("crossings:propose", "crossings:read"),
            allowed_agents=("svc-1",),
            tenant_id="tenant-one",
            org_id="org-one",
        )
    )
    cert = _cert(fp, "svc-1")

    ctx_pure = resolve_http_caller_context(
        headers={"x-actentra-tenant-id": "tenant-evil"},
        client_cert=cert,
        cert_registry=reg,
        require_client_cert=True,
    )
    ctx_shared = resolve_http_caller_context(
        headers={"authorization": "Bearer shared-tok", "x-actentra-tenant-id": "tenant-evil"},
        expected_token="shared-tok",
        client_cert=cert,
        cert_registry=reg,
        require_client_cert=True,
    )
    assert ctx_pure.tenant_id == "tenant-one"
    assert ctx_pure.org_id == "org-one"
    assert ctx_shared.tenant_id == "tenant-one"
    assert ctx_shared.org_id == "org-one"

    # Org mismatch in token_principals + mTLS fails closed
    principals_bad_org = {
        "tok": {
            "principal_id": "svc-1",
            "principal_type": "authenticated_agent",
            "scopes": ["crossings:propose"],
            "allowed_agents": ["svc-1"],
            "tenant_id": "tenant-one",
            "org_id": "org-other",
        }
    }
    with pytest.raises(IdentitySecurityError, match="org mismatch"):
        resolve_http_caller_context(
            headers={"authorization": "Bearer tok"},
            token_principals=principals_bad_org,
            client_cert=cert,
            cert_registry=reg,
            require_client_cert=True,
        )


def test_11a_delegation_attenuates_wildcard_and_preserves_nested_scope() -> None:
    """NEW-02: Wildcard grant cannot widen a restricted caller; explicit grant attenuates."""
    reg = DelegationRegistry()
    root_op = CallerContext(
        principal_type=PrincipalType.AUTHENTICATED_OPERATOR,
        principal_id="root-op",
        authenticated=True,
        trust_domain="gateway_operator",
        scopes=("crossings:propose", "crossings:read"),
        allowed_agents=("*",),
    )
    g_wild = reg.register_grant(
        delegator=root_op,
        delegatee_id="sub-agent",
        allowed_agents=("*",),
        scopes=("crossings:propose", "crossings:read"),
        ttl_seconds=300,
    )
    principals = {
        "tok-sub": {
            "principal_id": "sub-agent",
            "principal_type": "authenticated_agent",
            "scopes": ["crossings:propose", "crossings:read"],
            "allowed_agents": ["sub-agent"],
        }
    }
    ctx = resolve_http_caller_context(
        headers={
            "authorization": "Bearer tok-sub",
            "x-actentra-delegated-by": "root-op",
            "x-actentra-delegation-grant": g_wild.grant_id,
        },
        token_principals=principals,
        delegation_registry=reg,
    )
    assert ctx.allowed_agents == ("sub-agent",)
    assert ctx.is_agent_allowed("other-agent") is False


def test_11a_cross_tenant_claim_outcome_execute_blocked(tmp_path: Path) -> None:
    """NEW-03: Tenant B cannot claim, record outcome, or execute Tenant A's crossing."""
    store = ReceiptStore(tmp_path / "t11a.db")
    b = Boundary(policy=load_policy_yaml(_POLICY), receipt_store=store)
    svc = AppServices(b)

    ctx_a = CallerContext(
        principal_type=PrincipalType.AUTHENTICATED_AGENT,
        principal_id="agent-a",
        authenticated=True,
        trust_domain="gateway_agent",
        scopes=("crossings:propose", "crossings:claim", "crossings:outcome", "crossings:execute"),
        allowed_agents=("agent-a",),
        tenant_id="tenant-a",
    )
    ctx_b = CallerContext(
        principal_type=PrincipalType.AUTHENTICATED_AGENT,
        principal_id="agent-b",
        authenticated=True,
        trust_domain="gateway_agent",
        scopes=("crossings:propose", "crossings:claim", "crossings:outcome", "crossings:execute"),
        allowed_agents=("*",),
        tenant_id="tenant-b",
    )
    approver_a = CallerContext(
        principal_type=PrincipalType.HUMAN_APPROVER,
        principal_id="app-a",
        authenticated=True,
        trust_domain="gateway_operator",
        scopes=("crossings:approve", "crossings:read"),
        roles=("approver",),
        tenant_id="tenant-a",
    )

    sub_read = svc.submit_crossing(
        {
            "tool": "fs.read",
            "verb": "read",
            "resource": f"path:{tmp_path / 'a.txt'}",
            "params": {"path": str(tmp_path / "a.txt")},
            "session_id": "s-a",
            "agent_id": "agent-a",
            "execute": False,
        },
        caller_context=ctx_a,
    )
    cid_read = sub_read["crossing_id"]

    # Cross-tenant claim & outcome must fail closed
    assert svc.claim_crossing_for_execution(cid_read, caller_context=ctx_b)["code"] == "forbidden"
    assert (
        svc.record_external_outcome(cid_read, status="success", caller_context=ctx_b)["code"]
        == "forbidden"
    )

    # Cross-tenant execute_approved_crossing must not find/execute Tenant A's approval
    sub_write = svc.submit_crossing(
        {
            "tool": "fs.write",
            "verb": "write",
            "resource": f"path:{tmp_path / 'w.txt'}",
            "params": {"path": str(tmp_path / "w.txt"), "content": "x"},
            "session_id": "s-a",
            "agent_id": "agent-a",
            "execute": False,
        },
        caller_context=ctx_a,
    )
    cid_write = sub_write["crossing_id"]
    svc.resolve_approval(cid_write, approved=True, caller_context=approver_a)
    exec_b = svc.execute_approved_crossing(cid_write, caller_context=ctx_b)
    assert "error" in exec_b
