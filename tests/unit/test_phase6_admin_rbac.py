"""Phase 6 Checkpoint 4: Enterprise RBAC, Separation of Duties, and Admin Audit tests."""

from __future__ import annotations

import base64
import json
import time
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa

from actentra.boundary import Boundary
from actentra_core.checkpoints import (
    FileCheckpointAnchor,
    KeyRecord,
    KeyRing,
    SecurityProfile,
    generate_ed25519_keypair,
)
from actentra_core.identity import (
    CallerContext,
    CredentialRevocationRegistry,
    EnterpriseRole,
    IdentitySecurityError,
    PrincipalType,
    verify_oidc_jwt_rs256,
)
from actentra_core.policy import load_policy_yaml
from actentra_core.receipts import ReceiptStore
from actentra_gateway.services import AppServices, ExecutorRegistry

_POLICY_YAML = """
version: 1
policy_id: "rbac-test-policy"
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
    reason: "allow"
"""


def _make_services(tmp_path: Path) -> AppServices:
    db_path = tmp_path / "rbac.db"
    policy = load_policy_yaml(_POLICY_YAML)
    reg = ExecutorRegistry()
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
    principal_type: PrincipalType = PrincipalType.HUMAN_OPERATOR,
) -> CallerContext:
    return CallerContext(
        principal_type=principal_type,
        principal_id=principal_id,
        authenticated=True,
        trust_domain="enterprise",
        scopes=(),
        allowed_agents=(principal_id,),
        authenticated_principal_id=principal_id,
        tenant_id=tenant_id,
        roles=(role.value,),
    )


def test_auditor_and_developer_cannot_mutate_security_state(tmp_path: Path) -> None:
    services = _make_services(tmp_path)
    auditor = _role_caller("alice-auditor", EnterpriseRole.AUDITOR)
    dev = _role_caller("bob-dev", EnterpriseRole.DEVELOPER)

    # Auditor can read receipts and admin audit events (and reading receipts is audited)
    assert services.query_receipts(caller_context=auditor)["total_count"] == 0
    aud_events = services.list_admin_audit_events(caller_context=auditor)
    assert len(aud_events) == 1
    assert aud_events[0]["action"] == "audit:query"

    # Auditor cannot freeze, assign roles, or resolve approvals
    with pytest.raises(IdentitySecurityError, match="lacks 'system:freeze' scope"):
        services.freeze(caller_context=auditor)
    with pytest.raises(IdentitySecurityError, match="lacks 'roles:assign' scope"):
        services.assign_role(
            principal_id="bob-dev",
            role=EnterpriseRole.OPERATOR,
            caller_context=auditor,
        )
    with pytest.raises(IdentitySecurityError, match="lacks 'system:freeze' scope"):
        services.freeze(caller_context=dev)


def test_self_privilege_escalation_and_unauthorized_role_assignment_blocked(
    tmp_path: Path,
) -> None:
    services = _make_services(tmp_path)
    org_admin = _role_caller("org-admin-1", EnterpriseRole.ORG_ADMIN)

    # Self-escalation denied and audited
    with pytest.raises(IdentitySecurityError, match="Self-privilege escalation is prohibited"):
        services.assign_role(
            principal_id="org-admin-1",
            role=EnterpriseRole.SECURITY_ADMIN,
            caller_context=org_admin,
        )
    events = services.list_admin_audit_events(caller_context=org_admin)
    assert any(e["outcome"] == "denied_self_escalation" for e in events)

    # org_admin cannot unilaterally grant security_admin to someone else
    with pytest.raises(IdentitySecurityError, match="Assigning 'security_admin' requires"):
        services.assign_role(
            principal_id="carol",
            role=EnterpriseRole.SECURITY_ADMIN,
            caller_context=org_admin,
        )

    # Administrative role cannot be assigned to an agent principal
    with pytest.raises(IdentitySecurityError, match="cannot be assigned to principal type"):
        services.assign_role(
            principal_id="agent-1",
            role=EnterpriseRole.AUDITOR,
            target_principal_type=PrincipalType.AUTHENTICATED_AGENT,
            caller_context=org_admin,
        )

    # Even if an agent CallerContext claims an admin role, admin scopes are not granted
    spoofed_agent = _role_caller(
        "agent-1",
        EnterpriseRole.ORG_ADMIN,
        principal_type=PrincipalType.AUTHENTICATED_AGENT,
    )
    assert not spoofed_agent.has_role(EnterpriseRole.ORG_ADMIN)
    assert not spoofed_agent.has_scope("roles:assign")


def test_role_assignment_revocation_and_tenant_scoping(tmp_path: Path) -> None:
    services = _make_services(tmp_path)
    org_a = _role_caller("org-a", EnterpriseRole.ORG_ADMIN, tenant_id="tenant-a")
    org_b = _role_caller("org-b", EnterpriseRole.ORG_ADMIN, tenant_id="tenant-b")

    assigned = services.assign_role(
        principal_id="carol",
        role=EnterpriseRole.POLICY_ADMIN,
        reason="Q4 policy onboarding",
        caller_context=org_a,
    )
    assert assigned["tenant_id"] == "tenant-a"
    assert services.boundary.receipt_store.get_active_roles("carol", tenant_id="tenant-a") == (
        "policy_admin",
    )

    # Tenant B cannot see or revoke Tenant A's role assignment
    assert services.list_role_assignments(caller_context=org_b) == []
    rev_b = services.revoke_role(
        assignment_id=assigned["assignment_id"],
        caller_context=org_b,
    )
    assert rev_b["revoked_count"] == 0

    # Tenant A revokes Carol's role
    rev_a = services.revoke_role(
        assignment_id=assigned["assignment_id"],
        reason="offboarded",
        caller_context=org_a,
    )
    assert rev_a["revoked_count"] == 1
    assert services.boundary.receipt_store.get_active_roles("carol", tenant_id="tenant-a") == ()


def test_oidc_jwt_rs256_verification_and_revocation() -> None:
    priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pub_pem = priv.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )

    def _b64(data: bytes) -> str:
        return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")

    now = time.time()
    header = _b64(json.dumps({"alg": "RS256", "typ": "JWT"}).encode("utf-8"))
    claims = _b64(
        json.dumps(
            {
                "iss": "https://idp.enterprise.local",
                "aud": "actentra-gateway",
                "sub": "alice@enterprise.local",
                "tenant_id": "tenant-acme",
                "roles": ["security_admin"],
                "jti": "jwt-123",
                "iat": now,
                "exp": now + 300,
            }
        ).encode("utf-8")
    )
    signing_input = f"{header}.{claims}".encode("ascii")
    sig = _b64(priv.sign(signing_input, padding.PKCS1v15(), hashes.SHA256()))
    jwt_token = f"{header}.{claims}.{sig}"

    ctx = verify_oidc_jwt_rs256(
        jwt_token,
        rsa_pubkey_pem=pub_pem,
        expected_issuer="https://idp.enterprise.local",
        expected_audience="actentra-gateway",
    )
    assert ctx.authenticated is True
    assert ctx.principal_id == "alice@enterprise.local"
    assert ctx.tenant_id == "tenant-acme"
    assert ctx.has_role(EnterpriseRole.SECURITY_ADMIN)
    assert ctx.has_scope("policies:approve")

    # Wrong audience fails closed
    with pytest.raises(IdentitySecurityError, match="audience mismatch"):
        verify_oidc_jwt_rs256(
            jwt_token,
            rsa_pubkey_pem=pub_pem,
            expected_issuer="https://idp.enterprise.local",
            expected_audience="wrong-aud",
        )

    # Revoked credential fails closed
    rev = CredentialRevocationRegistry()
    rev.revoke_credential("jwt-123", reason="compromised")
    with pytest.raises(IdentitySecurityError, match="revoked"):
        verify_oidc_jwt_rs256(
            jwt_token,
            rsa_pubkey_pem=pub_pem,
            expected_issuer="https://idp.enterprise.local",
            expected_audience="actentra-gateway",
            revocation_registry=rev,
        )
