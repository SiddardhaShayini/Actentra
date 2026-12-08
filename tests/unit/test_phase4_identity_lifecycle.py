"""Phase 4 Checkpoint 3 tests: Identity authentication, assurance, and lifecycle."""

from __future__ import annotations

import time

import pytest

from actentra_core.checkpoints import generate_ed25519_keypair
from actentra_core.identity import (
    AuthAssuranceLevel,
    CallerContext,
    CredentialRevocationRegistry,
    IdentitySecurityError,
    PrincipalType,
    issue_signed_principal_token,
    make_local_caller_context,
    resolve_http_caller_context,
    verify_signed_principal_token,
)


def test_signed_principal_token_ed25519_and_hmac_lifecycle() -> None:
    priv_pem, pub_pem = generate_ed25519_keypair()
    rev_reg = CredentialRevocationRegistry()

    tok = issue_signed_principal_token(
        principal_id="agent-alpha",
        principal_type=PrincipalType.AUTHENTICATED_AGENT,
        issuer="actentra-auth.example",
        audience="actentra-gateway",
        session_id="sess-01",
        ttl_seconds=120.0,
        privkey_pem=priv_pem,
    )
    ctx = verify_signed_principal_token(
        tok,
        pubkey_pem=pub_pem,
        expected_issuer="actentra-auth.example",
        expected_audience="actentra-gateway",
        expected_session_id="sess-01",
        revocation_registry=rev_reg,
    )
    assert ctx.authenticated is True
    assert ctx.authenticated_identity == "agent-alpha"
    assert ctx.effective_principal_id == "agent-alpha"
    assert ctx.original_initiating_principal_id == "agent-alpha"
    assert ctx.credential is not None
    assert ctx.credential.assurance_level == AuthAssuranceLevel.SIGNED_TOKEN
    assert ctx.credential.is_local_dev is False

    # HMAC token
    secret = b"0123456789abcdef0123456789abcdef"
    hmac_tok = issue_signed_principal_token(
        principal_id="svc-billing",
        principal_type=PrincipalType.SERVICE,
        issuer="internal-idp",
        ttl_seconds=60.0,
        hmac_secret=secret,
    )
    hmac_ctx = verify_signed_principal_token(
        hmac_tok,
        hmac_secret=secret,
        expected_issuer="internal-idp",
        revocation_registry=rev_reg,
    )
    assert hmac_ctx.principal_type == PrincipalType.SERVICE
    assert hmac_ctx.effective_principal_id == "svc-billing"


def test_signed_token_rejects_tamper_wrong_issuer_audience_expiry_and_session() -> None:
    priv_pem, pub_pem = generate_ed25519_keypair()
    _, other_pub = generate_ed25519_keypair()

    tok = issue_signed_principal_token(
        principal_id="agent-beta",
        issuer="trusted-idp",
        audience="gw-prod",
        session_id="sess-A",
        ttl_seconds=30.0,
        privkey_pem=priv_pem,
    )

    # Tampered token
    parts = tok.split(".")
    tampered = f"{parts[0]}.{parts[1]}.AAAA"
    with pytest.raises(IdentitySecurityError):
        verify_signed_principal_token(tampered, pubkey_pem=pub_pem)

    # Wrong key
    with pytest.raises(IdentitySecurityError):
        verify_signed_principal_token(tok, pubkey_pem=other_pub)

    # Wrong issuer
    with pytest.raises(IdentitySecurityError, match="Untrusted token issuer"):
        verify_signed_principal_token(tok, pubkey_pem=pub_pem, expected_issuer="evil-idp")

    # Wrong audience
    with pytest.raises(IdentitySecurityError, match="audience mismatch"):
        verify_signed_principal_token(tok, pubkey_pem=pub_pem, expected_audience="other-gw")

    # Cross-session replay
    with pytest.raises(IdentitySecurityError, match="Session mismatch"):
        verify_signed_principal_token(tok, pubkey_pem=pub_pem, expected_session_id="sess-B")

    # Expired credential
    with pytest.raises(IdentitySecurityError, match="expired"):
        verify_signed_principal_token(tok, pubkey_pem=pub_pem, at_time=time.time() + 120.0)


def test_revocation_of_credential_principal_and_session() -> None:
    secret = b"abcdef0123456789abcdef0123456789"
    rev_reg = CredentialRevocationRegistry()
    tok = issue_signed_principal_token(
        principal_id="agent-gamma",
        issuer="idp",
        session_id="sess-gamma",
        credential_id="cred-gamma-1",
        hmac_secret=secret,
    )
    ctx = verify_signed_principal_token(tok, hmac_secret=secret, revocation_registry=rev_reg)
    ctx.validate_lifecycle(revocation_registry=rev_reg, allow_local_dev=False)

    # Revoke credential_id
    rev_reg.revoke_credential("cred-gamma-1", reason="compromised")
    with pytest.raises(IdentitySecurityError, match="revoked"):
        verify_signed_principal_token(tok, hmac_secret=secret, revocation_registry=rev_reg)
    with pytest.raises(IdentitySecurityError, match="revoked"):
        ctx.validate_lifecycle(revocation_registry=rev_reg, allow_local_dev=False)

    # Revoke principal_id
    rev_reg.clear()
    rev_reg.revoke_principal("agent-gamma", reason="disabled")
    with pytest.raises(IdentitySecurityError, match="revoked"):
        ctx.validate_lifecycle(revocation_registry=rev_reg, allow_local_dev=False)

    # Revoke session_id
    rev_reg.clear()
    rev_reg.revoke_session("sess-gamma", reason="logout")
    with pytest.raises(IdentitySecurityError, match="revoked"):
        ctx.validate_lifecycle(revocation_registry=rev_reg, allow_local_dev=False)


def test_local_dev_distinguished_and_claimed_identity_cannot_override_effective() -> None:
    local_ctx = make_local_caller_context("dev-user")
    assert local_ctx.credential is not None
    assert local_ctx.credential.is_local_dev is True
    assert local_ctx.credential.assurance_level == AuthAssuranceLevel.LOCAL_DEV_EPHEMERAL

    local_ctx.validate_lifecycle(allow_local_dev=True)
    with pytest.raises(IdentitySecurityError, match="Local development identity"):
        local_ctx.validate_lifecycle(allow_local_dev=False)

    # Claimed identity cannot override effective_principal_id even for trusted operator
    op_ctx = CallerContext(
        principal_type=PrincipalType.AUTHENTICATED_OPERATOR,
        principal_id="op-real",
        authenticated=True,
        trust_domain="prod",
        scopes=("*",),
        allowed_agents=("*",),
        claimed_identity="spoofed-admin",
        authenticated_principal_id="op-real",
    )
    assert op_ctx.effective_principal_id == "op-real"

    # Reserved identifiers rejected on token issuance
    with pytest.raises(IdentitySecurityError, match="reserved"):
        issue_signed_principal_token(
            principal_id="system",
            issuer="idp",
            hmac_secret=b"0123456789abcdef0123456789abcdef",
        )


def test_http_caller_context_resolves_signed_bearer_token() -> None:
    priv_pem, pub_pem = generate_ed25519_keypair()
    rev_reg = CredentialRevocationRegistry()
    tok = issue_signed_principal_token(
        principal_id="http-agent-1",
        issuer="gw-idp",
        audience="actentra-api",
        privkey_pem=priv_pem,
    )
    ctx = resolve_http_caller_context(
        headers={"authorization": f"Bearer {tok}"},
        remote_addr="10.0.0.5",
        token_pubkey_pem=pub_pem,
        expected_token_issuer="gw-idp",
        expected_token_audience="actentra-api",
        revocation_registry=rev_reg,
    )
    assert ctx.authenticated is True
    assert ctx.effective_principal_id == "http-agent-1"
    assert ctx.credential is not None
    assert ctx.credential.assurance_level == AuthAssuranceLevel.SIGNED_TOKEN

    # Forged x-actentra-identity header cannot impersonate another agent
    with pytest.raises(IdentitySecurityError, match="Conflicting identity claim"):
        resolve_http_caller_context(
            headers={
                "authorization": f"Bearer {tok}",
                "x-actentra-identity": "other-agent",
            },
            remote_addr="10.0.0.5",
            token_pubkey_pem=pub_pem,
            expected_token_issuer="gw-idp",
            expected_token_audience="actentra-api",
            revocation_registry=rev_reg,
        )
