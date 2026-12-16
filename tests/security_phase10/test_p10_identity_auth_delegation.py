"""Phase 10 Independent Security Re-Audit: Identity, Auth, mTLS & Delegation."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest

from actentra_core.checkpoints import generate_ed25519_keypair
from actentra_core.identity import (
    CallerContext,
    CertificateIdentity,
    CertificatePrincipalBinding,
    DelegationGrant,
    DelegationRegistry,
    IdentitySecurityError,
    MTLSPrincipalRegistry,
    PrincipalType,
    issue_signed_delegation_grant,
    resolve_http_caller_context,
    verify_signed_delegation_grant,
)


def _make_cert(fp: str, cn: str) -> CertificateIdentity:
    now = datetime.now(UTC)
    return CertificateIdentity(
        sha256_fingerprint=f"sha256:{fp}",
        subject_cn=cn,
        san_uris=(f"spiffe://actentra.local/{cn}",),
        san_dns=(),
        issuer_cn="Actentra-CA",
        issuer_dn="CN=Actentra-CA",
        serial_number="1001",
        not_valid_before=now - timedelta(hours=1),
        not_valid_after=now + timedelta(hours=1),
    )


def test_p10_f01_mtls_with_bearer_preserves_tenant_and_rejects_mismatch() -> None:
    """Verify F-01: mTLS + token_principals preserves tenant_id/roles and rejects mismatch."""
    reg = MTLSPrincipalRegistry()
    fp = "ab" * 32
    reg.register_binding(
        CertificatePrincipalBinding(
            principal_id="svc-worker-1",
            principal_type=PrincipalType.AUTHENTICATED_AGENT,
            fingerprints=(fp,),
            scopes=("crossings:propose", "crossings:read"),
            allowed_agents=("svc-worker-1",),
            tenant_id="tenant-alpha",
            org_id="org-alpha",
        )
    )
    cert = _make_cert(fp, "svc-worker-1")
    principals = {
        "tok-alpha": {
            "principal_id": "svc-worker-1",
            "principal_type": "authenticated_agent",
            "scopes": ["crossings:propose", "crossings:read"],
            "allowed_agents": ["svc-worker-1"],
            "tenant_id": "tenant-alpha",
            "roles": ["operator"],
        },
        "tok-beta": {
            "principal_id": "svc-worker-1",
            "principal_type": "authenticated_agent",
            "scopes": ["crossings:propose"],
            "allowed_agents": ["svc-worker-1"],
            "tenant_id": "tenant-beta",
            "roles": ["operator"],
        },
    }
    ctx = resolve_http_caller_context(
        headers={"authorization": "Bearer tok-alpha", "x-actentra-tenant-id": "tenant-evil"},
        token_principals=principals,
        client_cert=cert,
        cert_registry=reg,
        require_client_cert=True,
    )
    assert ctx.tenant_id == "tenant-alpha"
    assert ctx.org_id == "org-alpha"
    assert ctx.roles == ("operator",)

    with pytest.raises(IdentitySecurityError, match="tenant mismatch"):
        resolve_http_caller_context(
            headers={"authorization": "Bearer tok-beta"},
            token_principals=principals,
            client_cert=cert,
            cert_registry=reg,
            require_client_cert=True,
        )


def test_p10_new_pure_mtls_drops_tenant_id_and_org_id() -> None:
    """NEW-01: Pure mTLS (no Bearer token) silently drops cert_binding.tenant_id & org_id."""
    reg = MTLSPrincipalRegistry()
    fp = "cd" * 32
    reg.register_binding(
        CertificatePrincipalBinding(
            principal_id="mtls-only-agent",
            principal_type=PrincipalType.AUTHENTICATED_AGENT,
            fingerprints=(fp,),
            scopes=("crossings:propose", "crossings:read"),
            allowed_agents=("mtls-only-agent",),
            tenant_id="tenant-isolated",
            org_id="org-isolated",
        )
    )
    cert = _make_cert(fp, "mtls-only-agent")
    ctx = resolve_http_caller_context(
        headers={},
        client_cert=cert,
        cert_registry=reg,
        require_client_cert=True,
    )
    # BUG REPRODUCTION: cert_binding has tenant_id='tenant-isolated', but ctx.tenant_id == 'default'
    assert ctx.tenant_id == "default"
    assert ctx.org_id is None


def test_p10_new_shared_token_with_mtls_drops_tenant_id() -> None:
    """NEW-01b: Shared expected_token + mTLS cert_binding silently drops tenant_id & org_id."""
    reg = MTLSPrincipalRegistry()
    fp = "ef" * 32
    reg.register_binding(
        CertificatePrincipalBinding(
            principal_id="shared-mtls-agent",
            principal_type=PrincipalType.AUTHENTICATED_OPERATOR,
            fingerprints=(fp,),
            scopes=("crossings:propose", "crossings:read"),
            allowed_agents=("shared-mtls-agent",),
            tenant_id="tenant-isolated",
            org_id="org-isolated",
        )
    )
    cert = _make_cert(fp, "shared-mtls-agent")
    ctx = resolve_http_caller_context(
        headers={"authorization": "Bearer shared-secret-123"},
        expected_token="shared-secret-123",
        client_cert=cert,
        cert_registry=reg,
        require_client_cert=True,
    )
    assert ctx.tenant_id == "default"
    assert ctx.org_id is None


def test_p10_f02_and_new_delegation_allowed_agents_widening() -> None:
    """Verify F-02 attenuation and reproduce NEW-02: delegation widens restricted allowed_agents."""
    reg = DelegationRegistry()
    delegator = CallerContext(
        principal_type=PrincipalType.AUTHENTICATED_OPERATOR,
        principal_id="boss-agent",
        authenticated=True,
        trust_domain="gateway_operator",
        scopes=("crossings:propose", "crossings:read"),
        allowed_agents=("*",),
    )
    grant_wide = reg.register_grant(
        delegator=delegator,
        delegatee_id="worker-agent",
        allowed_agents=("*",),
        scopes=("crossings:propose", "crossings:read"),
        ttl_seconds=300,
    )
    principals = {
        "tok-worker": {
            "principal_id": "worker-agent",
            "principal_type": "authenticated_agent",
            "scopes": ["crossings:propose", "crossings:read"],
            "allowed_agents": ["agent-a"],
        }
    }
    ctx = resolve_http_caller_context(
        headers={
            "authorization": "Bearer tok-worker",
            "x-actentra-delegated-by": "boss-agent",
            "x-actentra-delegation-grant": grant_wide.grant_id,
        },
        token_principals=principals,
        delegation_registry=reg,
    )
    # BUG REPRODUCTION: ctx.allowed_agents was ("agent-a",), but grant widened it to ("*",)!
    assert ctx.allowed_agents == ("*",)
    assert ctx.is_agent_allowed("forbidden-admin-agent") is True


def test_p10_f03_delegation_grant_tampering_and_cross_tenant() -> None:
    """Verify F-03: Tampering tenant_id/cross_tenant_allowed invalidates signature."""
    priv_pem, pub_pem = generate_ed25519_keypair()
    delegator = CallerContext(
        principal_type=PrincipalType.AUTHENTICATED_OPERATOR,
        principal_id="lead-a",
        authenticated=True,
        trust_domain="gateway_operator",
        scopes=("crossings:propose",),
        allowed_agents=("worker-a",),
        tenant_id="tenant-a",
    )
    grant = issue_signed_delegation_grant(
        delegator=delegator,
        delegatee_id="worker-a",
        allowed_agents=("worker-a",),
        scopes=("crossings:propose",),
        privkey_pem=priv_pem,
        grant_id="g-p10-1",
        ttl_seconds=300,
    )
    ok, _ = verify_signed_delegation_grant(grant, pub_pem)
    assert ok is True

    tampered_tenant = DelegationGrant(
        **{**grant.to_dict(), "tenant_id": "tenant-b"},  # type: ignore[arg-type]
    )
    ok_t, _ = verify_signed_delegation_grant(tampered_tenant, pub_pem)
    assert ok_t is False

    tampered_cross = DelegationGrant(
        **{**grant.to_dict(), "cross_tenant_allowed": True},  # type: ignore[arg-type]
    )
    ok_c, _ = verify_signed_delegation_grant(tampered_cross, pub_pem)
    assert ok_c is False

    # Cross-tenant presentation fails closed
    reg = DelegationRegistry()
    reg.register_grant_direct(grant)
    principals = {
        "tok-b": {
            "principal_id": "worker-a",
            "principal_type": "authenticated_agent",
            "scopes": ["crossings:propose"],
            "allowed_agents": ["worker-a"],
            "tenant_id": "tenant-b",
        }
    }
    with pytest.raises(IdentitySecurityError, match="tenant"):
        resolve_http_caller_context(
            headers={
                "authorization": "Bearer tok-b",
                "x-actentra-delegated-by": "lead-a",
                "x-actentra-delegation-grant": "g-p10-1",
            },
            token_principals=principals,
            delegation_registry=reg,
        )


def test_p10_f04_f05_f06_f07_f08_boundary_conditions() -> None:
    """Verify F-04, F-05, F-06, F-07, F-08 independently."""
    op = CallerContext(
        principal_type=PrincipalType.HUMAN_OPERATOR,
        principal_id="oidc-user",
        authenticated=True,
        trust_domain="oidc",
        scopes=("crossings:read",),
        roles=(),
    )
    assert op.is_trusted_operator is False
    assert op.is_approver is False

    with pytest.raises(IdentitySecurityError, match="Session mismatch"):
        op.validate_lifecycle(expected_session_id="sess-123")

    with pytest.raises(IdentitySecurityError, match="Reserved system identifier"):
        resolve_http_caller_context(
            headers={"x-actentra-identity": " SYSTEM "},
            remote_addr="127.0.0.1",
            allow_unauthenticated_loopback=True,
        )

    reg = DelegationRegistry()
    delegator = CallerContext(
        principal_type=PrincipalType.AUTHENTICATED_OPERATOR,
        principal_id="a",
        authenticated=True,
        trust_domain="gateway_operator",
        scopes=("crossings:read",),
        allowed_agents=("b",),
    )
    with pytest.raises(IdentitySecurityError, match="positive"):
        reg.register_grant(
            delegator=delegator,
            delegatee_id="b",
            allowed_agents=("b",),
            scopes=("crossings:read",),
            ttl_seconds=0,
        )
    with pytest.raises(IdentitySecurityError, match="positive"):
        reg.register_grant(
            delegator=delegator,
            delegatee_id="b",
            allowed_agents=("b",),
            scopes=("crossings:read",),
            ttl_seconds=-10,
        )
