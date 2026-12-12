"""Phase 7 Adversarial Security Tests — Class A: Identity & Authorization.

These tests independently probe Actentra's authentication, principal binding,
mTLS/OIDC validation, delegation attenuation, RBAC, and ExecutionClaim boundaries.
"""

from __future__ import annotations

import base64
import hashlib
import json
import time
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519, rsa

from actentra_core.identity import (
    CallerContext,
    CertificateIdentity,
    CertificatePrincipalBinding,
    DelegationRegistry,
    IdentitySecurityError,
    MTLSPrincipalRegistry,
    PrincipalType,
    issue_signed_delegation_grant,
    resolve_http_caller_context,
    verify_oidc_jwt_rs256,
    verify_signed_delegation_grant,
)
from actentra_core.receipts import ReceiptStore


def _ed25519_pair() -> tuple[bytes, bytes]:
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
    return priv_pem, pub_pem


class TestIdentityAndAuthControls:
    """Verify positive security controls and probe bypasses in identity.py & claims."""

    def test_structured_bearer_spoofing_blocked_when_secret_configured(self) -> None:
        with pytest.raises(IdentitySecurityError):
            resolve_http_caller_context(
                headers={"authorization": "Bearer operator:attacker"},
                expected_token="super-secret-token",
                remote_addr="127.0.0.1",
                allow_unauthenticated_loopback=False,
            )

    def test_finding_reserved_system_id_allowed_in_unauthenticated_loopback(self) -> None:
        """CONFIRMED FINDING: unauthenticated loopback caller can claim reserved ID 'system'."""
        ctx = resolve_http_caller_context(
            headers={"x-actentra-identity": "system"},
            expected_token=None,
            remote_addr="127.0.0.1",
            allow_unauthenticated_loopback=True,
        )
        assert ctx.principal_id == "system"
        assert ctx.authenticated is True

    def test_oidc_rejects_alg_none_and_hs256_confusion(self) -> None:
        priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        pub_pem = priv.public_key().public_bytes(
            serialization.Encoding.PEM,
            serialization.PublicFormat.SubjectPublicKeyInfo,
        )

        def b64u(data: bytes) -> str:
            return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")

        now = int(time.time())
        payload = {
            "iss": "https://idp.example",
            "aud": "actentra",
            "sub": "alice",
            "exp": now + 300,
            "nbf": now - 10,
        }
        none_tok = (
            f"{b64u(json.dumps({'alg': 'none', 'typ': 'JWT'}).encode())}"
            f".{b64u(json.dumps(payload).encode())}."
        )
        with pytest.raises(IdentitySecurityError):
            verify_oidc_jwt_rs256(
                none_tok,
                rsa_pubkey_pem=pub_pem,
                expected_issuer="https://idp.example",
                expected_audience="actentra",
            )

        hs_tok = (
            f"{b64u(json.dumps({'alg': 'HS256', 'typ': 'JWT'}).encode())}"
            f".{b64u(json.dumps(payload).encode())}.sig"
        )
        with pytest.raises(IdentitySecurityError):
            verify_oidc_jwt_rs256(
                hs_tok,
                rsa_pubkey_pem=pub_pem,
                expected_issuer="https://idp.example",
                expected_audience="actentra",
            )

    def test_finding_mtls_overwrites_tenant_id_and_strips_roles(self) -> None:
        """CONFIRMED FINDING: _bind_transport_identity drops tenant_id, org_id, and roles."""
        cert_fp = f"sha256:{hashlib.sha256(b'dummy-cert').hexdigest()}"
        mtls_reg = MTLSPrincipalRegistry()
        mtls_reg.register_binding(
            CertificatePrincipalBinding(
                fingerprints=(cert_fp,),
                principal_id="alice",
                principal_type=PrincipalType.HUMAN_OPERATOR,
                scopes=("crossings:read", "admin:read"),
                allowed_agents=("*",),
                tenant_id="tenant-acme",
                org_id="org-acme",
            )
        )
        token_records = {
            "tok-alice": CallerContext(
                principal_id="alice",
                principal_type=PrincipalType.HUMAN_OPERATOR,
                authenticated=True,
                trust_domain="token",
                scopes=("crossings:read", "admin:read"),
                allowed_agents=("*",),
                tenant_id="tenant-acme",
                roles=("security_admin",),
            )
        }
        now = datetime.now(UTC)
        ctx = resolve_http_caller_context(
            headers={"authorization": "Bearer tok-alice"},
            token_principals=token_records,
            cert_registry=mtls_reg,
            client_cert=CertificateIdentity(
                sha256_fingerprint=cert_fp,
                subject_cn="alice",
                issuer_cn="ca",
                issuer_dn="CN=ca",
                san_uris=(),
                san_dns=(),
                serial_number="1",
                not_valid_before=now - timedelta(days=1),
                not_valid_after=now + timedelta(days=30),
            ),
            remote_addr="10.0.0.5",
        )
        # Reproduces bug: tenant_id downgraded to "default" and roles stripped to ()
        assert ctx.tenant_id == "default"
        assert ctx.roles == ()

    def test_finding_delegation_allowed_agents_union_instead_of_intersection(self) -> None:
        """CONFIRMED FINDING: resolve_http_caller_context unions allowed_agents."""
        op_ctx = CallerContext(
            principal_id="op-1",
            principal_type=PrincipalType.HUMAN_OPERATOR,
            authenticated=True,
            trust_domain="token",
            scopes=("crossings:execute",),
            allowed_agents=("*",),
        )
        reg = DelegationRegistry()
        grant = reg.register_grant(
            delegator=op_ctx,
            delegatee_id="agent-runner",
            scopes=("crossings:execute",),
            allowed_agents=("restricted-agent",),
            ttl_seconds=600,
        )
        token_records = {
            "tok-runner": CallerContext(
                principal_id="agent-runner",
                principal_type=PrincipalType.AUTHENTICATED_AGENT,
                authenticated=True,
                trust_domain="token",
                scopes=("crossings:execute", "crossings:read"),
                allowed_agents=("*",),
            )
        }
        ctx = resolve_http_caller_context(
            headers={
                "authorization": "Bearer tok-runner",
                "x-actentra-delegation-grant": grant.grant_id,
                "x-actentra-delegated-by": "op-1",
            },
            token_principals=token_records,
            delegation_registry=reg,
            remote_addr="127.0.0.1",
        )
        # Reproduces bug: "*" from token_records is retained alongside "restricted-agent"
        assert "*" in ctx.allowed_agents
        assert ctx.is_agent_allowed("any-arbitrary-agent") is True

    def test_finding_delegation_grant_signature_excludes_tenant_id(self) -> None:
        """CONFIRMED FINDING: tenant_id & cross_tenant_allowed omitted from signature."""
        priv_pem, pub_pem = _ed25519_pair()
        op_ctx = CallerContext(
            principal_id="op-1",
            principal_type=PrincipalType.HUMAN_OPERATOR,
            authenticated=True,
            trust_domain="token",
            scopes=("crossings:execute",),
            allowed_agents=("*",),
        )
        grant = issue_signed_delegation_grant(
            privkey_pem=priv_pem,
            delegator=op_ctx,
            delegatee_id="agent-1",
            scopes=("crossings:execute",),
            allowed_agents=("agent-1",),
            ttl_seconds=300,
        )
        import dataclasses

        tampered = dataclasses.replace(
            grant,
            tenant_id="victim-tenant",
            cross_tenant_allowed=True,
        )
        ok, _ = verify_signed_delegation_grant(tampered, pubkey_pem=pub_pem)
        assert ok is True

    def test_finding_untrusted_audience_header_fallback(self) -> None:
        """CONFIRMED FINDING: x-actentra-audience header used as expected_audience when None."""
        priv_pem, pub_pem = _ed25519_pair()
        op_ctx = CallerContext(
            principal_id="op-1",
            principal_type=PrincipalType.HUMAN_OPERATOR,
            authenticated=True,
            trust_domain="token",
            scopes=("crossings:execute",),
            allowed_agents=("*",),
        )
        reg = DelegationRegistry()
        grant = reg.register_grant(
            delegator=op_ctx,
            delegatee_id="agent-1",
            scopes=("crossings:execute",),
            allowed_agents=("agent-1",),
            ttl_seconds=300,
            audience="https://gateway-b.internal",
        )
        token_records = {
            "tok-1": CallerContext(
                principal_id="agent-1",
                principal_type=PrincipalType.AUTHENTICATED_AGENT,
                authenticated=True,
                trust_domain="token",
                scopes=("crossings:execute",),
                allowed_agents=("agent-1",),
            )
        }
        ctx = resolve_http_caller_context(
            headers={
                "authorization": "Bearer tok-1",
                "x-actentra-delegation-grant": grant.grant_id,
                "x-actentra-delegated-by": "op-1",
                "x-actentra-audience": "https://gateway-b.internal",
            },
            token_principals=token_records,
            delegation_registry=reg,
            expected_token_audience=None,
            remote_addr="127.0.0.1",
        )
        assert ctx.delegation_grant_id == grant.grant_id

    def test_finding_human_operator_empty_roles_is_trusted_operator_and_approver(self) -> None:
        """CONFIRMED FINDING: HUMAN_OPERATOR with roles=() gets is_trusted_operator=True."""
        ctx = CallerContext(
            principal_id="basic-user",
            principal_type=PrincipalType.HUMAN_OPERATOR,
            authenticated=True,
            trust_domain="oidc",
            scopes=("crossings:read",),
            roles=(),
        )
        assert ctx.is_trusted_operator is True
        assert ctx.is_approver is True
        assert ctx.is_agent_allowed("any-agent") is True

    def test_finding_validate_lifecycle_skips_session_check_when_none(self) -> None:
        """CONFIRMED FINDING: validate_lifecycle skips expected_session_id if None."""
        ctx = CallerContext(
            principal_id="agent-1",
            principal_type=PrincipalType.AUTHENTICATED_AGENT,
            authenticated=True,
            trust_domain="token",
            session_id=None,
        )
        ctx.validate_lifecycle(expected_session_id="sess-specific-123")

    def test_finding_register_grant_zero_ttl_creates_non_expiring_grant(self) -> None:
        """CONFIRMED FINDING: ttl_seconds <= 0 creates a non-expiring grant."""
        op_ctx = CallerContext(
            principal_id="op-1",
            principal_type=PrincipalType.HUMAN_OPERATOR,
            authenticated=True,
            trust_domain="token",
            scopes=("crossings:execute",),
            allowed_agents=("*",),
        )
        reg = DelegationRegistry()
        grant = reg.register_grant(
            delegator=op_ctx,
            delegatee_id="agent-1",
            scopes=("crossings:execute",),
            allowed_agents=("agent-1",),
            ttl_seconds=0,
        )
        assert grant.expires_at is None
        assert grant.is_valid(at_time=time.time() + 10_000_000) is True

    def test_finding_consume_execution_claim_anonymous_executor_and_session_bypass(
        self, tmp_path: Path
    ) -> None:
        """CONFIRMED FINDING: anonymous_executor bypasses executor binding & session_id."""
        store = ReceiptStore(tmp_path / "receipts.db")
        claim = store.issue_execution_claim(
            crossing_id="cross-1",
            executor_principal_id="trusted-executor-1",
            session_id="sess-A",
            canonical_hash="sha256:abc",
            ttl_seconds=300.0,
        )
        consumed = store.consume_execution_claim(
            claim.claim_id,
            executor_principal_id="anonymous_executor",
            crossing_id="cross-1",
            canonical_hash="sha256:abc",
        )
        assert consumed.status == "consumed"
