"""Phase 4 Checkpoint 4 tests: Delegation, attenuation, cycle detection, and revocation."""

from __future__ import annotations

import time
from pathlib import Path

import pytest

from actentra_core.checkpoints import generate_ed25519_keypair
from actentra_core.identity import (
    CallerContext,
    DelegationGrant,
    DelegationRegistry,
    IdentitySecurityError,
    PrincipalType,
    issue_signed_delegation_grant,
    make_local_caller_context,
    verify_signed_delegation_grant,
)


def test_attenuated_delegation_tools_verbs_resources_and_signed_v2(tmp_path: Path) -> None:
    priv_pem, pub_pem = generate_ed25519_keypair()
    alice = make_local_caller_context("alice")
    ws = (tmp_path / "workspace").as_posix()

    grant = issue_signed_delegation_grant(
        delegator=alice,
        delegatee_id="worker-1",
        allowed_agents=("alice", "worker-1"),
        scopes=("crossings:propose", "crossings:execute"),
        allowed_tools=("fs.read", "fs.list"),
        allowed_verbs=("read",),
        allowed_resources=(f"path:{ws}/**",),
        allow_subdelegation=False,
        ttl_seconds=120.0,
        privkey_pem=priv_pem,
    )
    assert grant.version == 2
    assert grant.original_principal_id == "alice"
    ok, msg = verify_signed_delegation_grant(
        grant, pub_pem, expected_delegatee="worker-1", expected_delegator="alice"
    )
    assert ok is True, msg

    reg = DelegationRegistry()
    reg.register_grant_direct(grant)

    # Allowed action passes
    reg.validate_grant_binding(
        grant.grant_id,
        authenticated_delegatee_id="worker-1",
        required_tool="fs.read",
        required_verb="read",
        required_resource=f"path:{ws}/notes.txt",
    )

    # Tool escalation rejected
    with pytest.raises(IdentitySecurityError, match="Delegation tool violation"):
        reg.validate_grant_binding(
            grant.grant_id,
            authenticated_delegatee_id="worker-1",
            required_tool="http.post",
            required_verb="read",
            required_resource=f"path:{ws}/notes.txt",
        )

    # Verb escalation rejected
    with pytest.raises(IdentitySecurityError, match="Delegation verb violation"):
        reg.validate_grant_binding(
            grant.grant_id,
            authenticated_delegatee_id="worker-1",
            required_tool="fs.read",
            required_verb="write",
            required_resource=f"path:{ws}/notes.txt",
        )

    # Resource escalation rejected
    with pytest.raises(IdentitySecurityError, match="Delegation resource violation"):
        reg.validate_grant_binding(
            grant.grant_id,
            authenticated_delegatee_id="worker-1",
            required_tool="fs.read",
            required_verb="read",
            required_resource=f"path:{(tmp_path / 'secrets' / 'key.pem').as_posix()}",
        )


def test_subdelegation_attenuation_and_prohibition(tmp_path: Path) -> None:
    reg = DelegationRegistry()
    alice = make_local_caller_context("alice")
    ws = (tmp_path / "workspace").as_posix()

    # Grant prohibiting subdelegation even if max_depth=3
    g_no_sub = reg.register_grant(
        delegator=alice,
        delegatee_id="bob",
        allowed_agents=("alice", "bob"),
        scopes=("crossings:propose", "crossings:execute"),
        allowed_tools=("fs.*",),
        allowed_verbs=("read", "write"),
        allowed_resources=(f"path:{ws}/**",),
        max_depth=3,
        allow_subdelegation=False,
        ttl_seconds=300.0,
    )
    bob_ctx = CallerContext(
        principal_type=PrincipalType.DELEGATED_AGENT,
        principal_id="bob",
        authenticated=True,
        trust_domain="gateway",
        scopes=("crossings:propose", "crossings:execute"),
        allowed_agents=("alice", "bob"),
        delegated_by="alice",
        delegation_grant_id=g_no_sub.grant_id,
        authenticated_principal_id="bob",
        delegation_grant=g_no_sub,
    )
    with pytest.raises(IdentitySecurityError, match="does not allow sub-delegation"):
        reg.register_grant(
            delegator=bob_ctx,
            delegatee_id="charlie",
            allowed_agents=("alice",),
            scopes=("crossings:propose",),
        )

    # Grant allowing subdelegation enforces tool/verb/resource attenuation
    g_sub = reg.register_grant(
        delegator=alice,
        delegatee_id="bob2",
        allowed_agents=("alice", "bob2"),
        scopes=("crossings:propose", "crossings:execute"),
        allowed_tools=("fs.read", "fs.write"),
        allowed_verbs=("read",),
        allowed_resources=(f"path:{ws}/docs/**",),
        max_depth=3,
        allow_subdelegation=True,
        ttl_seconds=300.0,
    )
    bob2_ctx = CallerContext(
        principal_type=PrincipalType.DELEGATED_AGENT,
        principal_id="bob2",
        authenticated=True,
        trust_domain="gateway",
        scopes=("crossings:propose", "crossings:execute"),
        allowed_agents=("alice", "bob2"),
        delegated_by="alice",
        delegation_grant_id=g_sub.grant_id,
        authenticated_principal_id="bob2",
        delegation_grant=g_sub,
    )
    with pytest.raises(IdentitySecurityError, match="Delegation tool violation"):
        reg.register_grant(
            delegator=bob2_ctx,
            delegatee_id="charlie",
            allowed_agents=("alice",),
            scopes=("crossings:propose",),
            allowed_tools=("http.post",),
        )
    with pytest.raises(IdentitySecurityError, match="Delegation resource violation"):
        reg.register_grant(
            delegator=bob2_ctx,
            delegatee_id="charlie",
            allowed_agents=("alice",),
            scopes=("crossings:propose",),
            allowed_tools=("fs.read",),
            allowed_verbs=("read",),
            allowed_resources=(f"path:{ws}/**",),
        )

    child = reg.register_grant(
        delegator=bob2_ctx,
        delegatee_id="charlie",
        allowed_agents=("alice",),
        scopes=("crossings:propose",),
        allowed_tools=("fs.read",),
        allowed_verbs=("read",),
        allowed_resources=(f"path:{ws}/docs/public/**",),
    )
    assert child.original_principal_id == "alice"
    assert child.depth == 2


def test_delegation_rejects_self_delegation_and_cycles() -> None:
    reg = DelegationRegistry()
    alice = make_local_caller_context("alice")

    # Self-delegation rejected
    with pytest.raises(IdentitySecurityError, match="Self-delegation"):
        reg.register_grant(
            delegator=alice,
            delegatee_id="alice",
            allowed_agents=("alice",),
            scopes=("crossings:propose",),
        )

    # Ancestor cycle A -> B -> A rejected on registration
    g_ab = reg.register_grant(
        delegator=alice,
        delegatee_id="bob",
        allowed_agents=("alice", "bob"),
        scopes=("crossings:propose",),
        max_depth=3,
        allow_subdelegation=True,
    )
    bob_ctx = CallerContext(
        principal_type=PrincipalType.DELEGATED_AGENT,
        principal_id="bob",
        authenticated=True,
        trust_domain="gateway",
        scopes=("crossings:propose",),
        allowed_agents=("alice", "bob"),
        delegated_by="alice",
        delegation_grant_id=g_ab.grant_id,
        authenticated_principal_id="bob",
        delegation_grant=g_ab,
    )
    with pytest.raises(IdentitySecurityError, match="Delegation cycle detected"):
        reg.register_grant(
            delegator=bob_ctx,
            delegatee_id="alice",
            allowed_agents=("alice",),
            scopes=("crossings:propose",),
        )

    # Pre-populated cyclic grants rejected in validate_grant_binding and safe on revocation
    c1 = DelegationGrant(
        grant_id="cyc-1",
        delegator_id="u1",
        delegatee_id="u2",
        allowed_agents=("u1",),
        scopes=("crossings:propose",),
        parent_grant_id="cyc-2",
        depth=1,
        max_depth=3,
        expires_at=time.time() + 100.0,
    )
    c2 = DelegationGrant(
        grant_id="cyc-2",
        delegator_id="u2",
        delegatee_id="u1",
        allowed_agents=("u1",),
        scopes=("crossings:propose",),
        parent_grant_id="cyc-1",
        depth=2,
        max_depth=3,
        expires_at=time.time() + 100.0,
    )
    reg.register_grant_direct(c1)
    reg.register_grant_direct(c2)
    with pytest.raises(IdentitySecurityError, match="Delegation cycle detected"):
        reg.validate_grant_binding("cyc-1", authenticated_delegatee_id="u2")
    assert reg.revoke_grant("cyc-1", make_local_caller_context("u1")) is True
