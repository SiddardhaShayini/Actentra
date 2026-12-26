"""Stage 3A regression tests: authorization for clearing session/principal taint."""

from __future__ import annotations

import logging
from pathlib import Path

import pytest

from actentra import Boundary
from actentra_core.identity import CallerContext, IdentitySecurityError, PrincipalType
from actentra_core.policy import load_policy_yaml
from actentra_core.receipts import ReceiptStore

_POLICY = """
version: 1
policy_id: "taint-clear-auth"
defaults:
  verdict: deny
rules:
  - id: allow-read
    match:
      tool: "fs.read"
    verdict: allow
"""


def _make_boundary(tmp_path: Path, caller_context: CallerContext | None = None) -> Boundary:
    store = ReceiptStore(tmp_path / "taint_auth.db")
    return Boundary(
        policy=load_policy_yaml(_POLICY),
        receipt_store=store,
        caller_context=caller_context,
    )


def _seed_untrusted(b: Boundary, session_id: str = "sess-1", principal_id: str = "agent-1") -> None:
    b.set_session_taint("untrusted", session_id=session_id, principal_id=principal_id)
    assert b.get_session_taint(session_id) == "untrusted"
    assert b.receipt_store.get_session_taint(session_id) == "untrusted"
    assert b.receipt_store.get_principal_taint(principal_id) == "untrusted"


@pytest.mark.parametrize("clear_value", ["trusted", "clean", ""])
def test_missing_caller_context_cannot_clear_taint(
    tmp_path: Path, caplog: pytest.LogCaptureFixture, clear_value: str
) -> None:
    """Missing both supplied and boundary caller context must fail closed and audit-log."""
    b = _make_boundary(tmp_path, caller_context=None)
    _seed_untrusted(b)

    with (
        caplog.at_level(logging.WARNING, logger="actentra.security"),
        pytest.raises(IdentitySecurityError, match="taint:clear"),
    ):
        b.set_session_taint(clear_value, session_id="sess-1", principal_id="agent-1")

    assert b.get_session_taint("sess-1") == "untrusted"
    assert b.receipt_store.get_session_taint("sess-1") == "untrusted"
    assert b.receipt_store.get_principal_taint("agent-1") == "untrusted"
    assert any(
        "Denied unauthorized attempt to clear taint" in rec.message for rec in caplog.records
    )


def test_agent_and_approver_and_unauthenticated_cannot_clear_taint(tmp_path: Path) -> None:
    """Agents, approvers, and unauthenticated callers cannot clear taint even with taint:clear."""
    b = _make_boundary(tmp_path, caller_context=None)
    _seed_untrusted(b)

    unauthorized_callers = [
        CallerContext(
            principal_type=PrincipalType.AUTHENTICATED_AGENT,
            principal_id="agent-1",
            authenticated=True,
            trust_domain="gateway_agent",
            scopes=("taint:clear", "crossings:propose"),
            allowed_agents=("agent-1",),
        ),
        CallerContext(
            principal_type=PrincipalType.HUMAN_APPROVER,
            principal_id="approver-1",
            authenticated=True,
            trust_domain="gateway_operator",
            scopes=("crossings:approve", "approvals:resolve", "taint:clear"),
            allowed_agents=("*",),
        ),
        CallerContext(
            principal_type=PrincipalType.AUTHENTICATED_OPERATOR,
            principal_id="unauth-op",
            authenticated=False,
            trust_domain="gateway_operator",
            scopes=("taint:clear", "*"),
            allowed_agents=("*",),
        ),
        CallerContext(
            principal_type=PrincipalType.AUTHENTICATED_OPERATOR,
            principal_id="op-no-scope",
            authenticated=True,
            trust_domain="gateway_operator",
            scopes=("operator:access", "crossings:read"),
            allowed_agents=("*",),
        ),
    ]

    for ctx in unauthorized_callers:
        with pytest.raises(IdentitySecurityError, match="authorized operators"):
            b.set_session_taint(
                "trusted",
                session_id="sess-1",
                principal_id="agent-1",
                caller_context=ctx,
            )
        assert b.get_session_taint("sess-1") == "untrusted"
        assert b.receipt_store.get_session_taint("sess-1") == "untrusted"
        assert b.receipt_store.get_principal_taint("agent-1") == "untrusted"


def test_authenticated_operator_with_clear_scope_can_clear_taint(tmp_path: Path) -> None:
    """Authenticated operators holding taint:clear or operator:* can clear persisted taint."""
    op_explicit = CallerContext(
        principal_type=PrincipalType.AUTHENTICATED_OPERATOR,
        principal_id="sec-op-1",
        authenticated=True,
        trust_domain="gateway_operator",
        scopes=("taint:clear",),
        allowed_agents=("*",),
    )
    b = _make_boundary(tmp_path, caller_context=None)
    _seed_untrusted(b, session_id="sess-explicit", principal_id="agent-explicit")

    b.set_session_taint(
        "trusted",
        session_id="sess-explicit",
        principal_id="agent-explicit",
        caller_context=op_explicit,
    )
    assert b.get_session_taint("sess-explicit") == "trusted"
    assert b.receipt_store.get_session_taint("sess-explicit") == "trusted"
    assert b.receipt_store.get_principal_taint("agent-explicit") == "trusted"

    # Boundary-level authorized operator context also works when caller_context is omitted
    op_wildcard = CallerContext(
        principal_type=PrincipalType.AUTHENTICATED_OPERATOR,
        principal_id="sec-op-2",
        authenticated=True,
        trust_domain="gateway_operator",
        scopes=("operator:*",),
        allowed_agents=("*",),
    )
    b2 = _make_boundary(tmp_path / "b2", caller_context=op_wildcard)
    _seed_untrusted(b2, session_id="sess-bound", principal_id="agent-bound")
    b2.set_session_taint("clean", session_id="sess-bound", principal_id="agent-bound")
    assert b2.get_session_taint("sess-bound") == "trusted"
    assert b2.receipt_store.get_session_taint("sess-bound") == "trusted"
    assert b2.receipt_store.get_principal_taint("agent-bound") == "trusted"
