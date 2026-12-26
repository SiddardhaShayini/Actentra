"""Stage 3B regression tests: delegation allowlist semantics & warrant holder binding.

Documents and verifies the actual delegation semantics in Actentra:
- `base_agents` in `_attenuate_delegated_agents()` is the *delegatee's* own allowlist.
- `grant_agents` is the *delegator-authorized* grant allowlist, enforced against the
  delegator and any parent grant chain in `DelegationRegistry.register_grant()`.
- Therefore an explicit grant `("alice",)` issued by `alice` to `bob` (`("bob",)`)
  must remain usable by `bob` (returning `("alice",)`), whereas:
  - A wildcard grant `("*",)` must NOT widen a restricted delegatee into `"*"`.
  - An empty grant `()` yields `()` (deny-all, never unrestricted).
  - A delegator cannot grant an agent they themselves are not authorized for.
  - A nested child grant cannot widen beyond its parent grant.
  - `Warrant` execution binds `holder` independently of `_attenuate_delegated_agents()`.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from actentra import ActionBlockedError, Boundary
from actentra_core.checkpoints import generate_ed25519_keypair
from actentra_core.identity import (
    CallerContext,
    DelegationRegistry,
    IdentitySecurityError,
    PrincipalType,
    _attenuate_delegated_agents,
    resolve_http_caller_context,
)
from actentra_core.policy import load_policy_yaml
from actentra_core.receipts import ReceiptStore
from actentra_core.warrants import issue_warrant

_POLICY = """
version: 1
policy_id: "delegation-attenuation"
defaults:
  verdict: deny
rules:
  - id: allow-read
    match:
      tool: "fs.read"
    verdict: allow
"""


@pytest.mark.parametrize(
    ("base_agents", "grant_agents", "expected"),
    [
        # Explicit delegator-authorized grant replaces delegatee base allowlist
        (("agent-a",), ("agent-b",), ("agent-b",)),
        # Equal explicit allowlists
        (("agent-a",), ("agent-a",), ("agent-a",)),
        # Deduplication preserves order
        (("agent-a",), ("agent-b", "agent-b", "agent-c"), ("agent-b", "agent-c")),
        # Unrestricted base & restricted grant -> attenuated to grant
        (("*",), ("agent-b",), ("agent-b",)),
        # Restricted base & unrestricted grant -> never widened to wildcard
        (("agent-a",), ("*",), ("agent-a",)),
        # Both unrestricted
        (("*",), ("*",), ("*",)),
        # Empty grant is deny-all, never unrestricted
        (("agent-a",), (), ()),
        (("*",), (), ()),
        ((), (), ()),
        # Empty base with wildcard grant stays empty
        ((), ("*",), ()),
        # Wildcard mixed with explicit entries in grant never widens restricted base
        (("agent-a",), ("agent-b", "*"), ("agent-a",)),
    ],
)
def test_attenuate_delegated_agents_semantics(
    base_agents: tuple[str, ...],
    grant_agents: tuple[str, ...],
    expected: tuple[str, ...],
) -> None:
    """_attenuate_delegated_agents preserves explicit delegated grants without wildcard widening."""
    assert _attenuate_delegated_agents(base_agents, grant_agents) == expected


def test_delegator_cannot_grant_unauthorized_agent_or_widen_nested_chain() -> None:
    """DelegationRegistry prevents delegators and child grants from widening authority."""
    reg = DelegationRegistry()
    alice = CallerContext(
        principal_type=PrincipalType.AUTHENTICATED_AGENT,
        principal_id="alice",
        authenticated=True,
        trust_domain="gateway_agent",
        scopes=("crossings:propose", "crossings:read"),
        allowed_agents=("alice",),
    )

    # Alice cannot delegate agent-b because Alice is only authorized for alice
    with pytest.raises(IdentitySecurityError, match="Delegation agent violation"):
        reg.register_grant(
            delegator=alice,
            delegatee_id="bob",
            allowed_agents=("agent-b",),
            scopes=("crossings:propose",),
            ttl_seconds=300,
        )

    # Legitimate Alice -> Bob grant for ("alice",) succeeds
    parent_grant = reg.register_grant(
        delegator=alice,
        delegatee_id="bob",
        allowed_agents=("alice",),
        scopes=("crossings:propose",),
        ttl_seconds=300,
        max_depth=2,
        allow_subdelegation=True,
    )

    # Bob acting under Alice's grant cannot sub-delegate charlie
    bob_delegated = CallerContext(
        principal_type=PrincipalType.DELEGATED_AGENT,
        principal_id="bob",
        authenticated=True,
        trust_domain="gateway_agent",
        scopes=("crossings:propose",),
        allowed_agents=("alice",),
        delegated_by="alice",
        delegation_grant_id=parent_grant.grant_id,
    )
    with pytest.raises(IdentitySecurityError, match="Delegation agent violation"):
        reg.register_grant(
            delegator=bob_delegated,
            delegatee_id="charlie",
            allowed_agents=("charlie",),
            scopes=("crossings:propose",),
            ttl_seconds=300,
        )


def test_runtime_delegation_preserves_legitimate_and_blocks_wildcard_widening() -> None:
    """Valid Alice->Bob grant lets Bob act as Alice only; wildcard grant never widens base."""
    reg = DelegationRegistry()
    alice = CallerContext(
        principal_type=PrincipalType.AUTHENTICATED_AGENT,
        principal_id="alice",
        authenticated=True,
        trust_domain="gateway_agent",
        scopes=("crossings:propose",),
        allowed_agents=("alice",),
    )
    g_alice = reg.register_grant(
        delegator=alice,
        delegatee_id="bob",
        allowed_agents=("alice",),
        scopes=("crossings:propose",),
        ttl_seconds=300,
    )
    principals = {
        "tok-bob": {
            "principal_id": "bob",
            "principal_type": "authenticated_agent",
            "scopes": ["crossings:propose"],
            "allowed_agents": ["bob"],
        }
    }

    # Bob CAN act as Alice under Alice's explicit grant
    ctx_ok = resolve_http_caller_context(
        headers={
            "authorization": "Bearer tok-bob",
            "x-actentra-identity": "alice",
            "x-actentra-delegated-by": "alice",
            "x-actentra-delegation-grant": g_alice.grant_id,
        },
        token_principals=principals,
        delegation_registry=reg,
    )
    assert ctx_ok.allowed_agents == ("alice",)
    assert ctx_ok.is_agent_allowed("alice") is True
    assert ctx_ok.is_agent_allowed("charlie") is False

    # Bob CANNOT assert charlie using Alice's grant
    with pytest.raises(IdentitySecurityError, match="Conflicting identity claim"):
        resolve_http_caller_context(
            headers={
                "authorization": "Bearer tok-bob",
                "x-actentra-identity": "charlie",
                "x-actentra-delegated-by": "alice",
                "x-actentra-delegation-grant": g_alice.grant_id,
            },
            token_principals=principals,
            delegation_registry=reg,
        )

    # Wildcard grant from operator does NOT widen restricted delegatee ("bob",)
    op = CallerContext(
        principal_type=PrincipalType.AUTHENTICATED_OPERATOR,
        principal_id="op",
        authenticated=True,
        trust_domain="gateway_operator",
        scopes=("crossings:propose",),
        allowed_agents=("*",),
    )
    g_wild = reg.register_grant(
        delegator=op,
        delegatee_id="bob",
        allowed_agents=("*",),
        scopes=("crossings:propose",),
        ttl_seconds=300,
    )
    ctx_wild = resolve_http_caller_context(
        headers={
            "authorization": "Bearer tok-bob",
            "x-actentra-delegated-by": "op",
            "x-actentra-delegation-grant": g_wild.grant_id,
        },
        token_principals=principals,
        delegation_registry=reg,
    )
    assert ctx_wild.allowed_agents == ("bob",)
    assert ctx_wild.is_agent_allowed("charlie") is False


def test_warrant_execution_binds_holder_independently(tmp_path: Path) -> None:
    """Warrant execution enforces exact holder binding independently of attenuation helper."""
    target = tmp_path / "data.txt"
    target.write_text("ok", encoding="utf-8")
    priv_pem, pub_pem = generate_ed25519_keypair()
    warrant = issue_warrant(
        holder="agent-a",
        allowed_tools=("fs.read",),
        allowed_resources=(f"path:{target}",),
        privkey_pem=priv_pem,
        issuer_id="issuer-op",
        ttl_seconds=300,
    )
    b = Boundary(
        policy=load_policy_yaml(_POLICY),
        receipt_store=ReceiptStore(tmp_path / "war.db"),
        warrant_public_key=pub_pem,
    )

    d_ok = b.dry_run(
        tool="fs.read",
        verb="read",
        resource=f"path:{target}",
        params={"path": str(target)},
        agent_id="agent-a",
        warrant=warrant,
    )
    assert d_ok.verdict.permits_execution is True

    with pytest.raises(ActionBlockedError) as exc_info:
        b.dry_run(
            tool="fs.read",
            verb="read",
            resource=f"path:{target}",
            params={"path": str(target)},
            agent_id="agent-b",
            warrant=warrant,
        )
    assert exc_info.value.decision.rule_id == "warrant:invalid"
