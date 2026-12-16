"""Phase 11 Stage 11C Regression Tests: Scoped Policy & HTTP Redirect/Host Security."""

from __future__ import annotations

import urllib.request
from pathlib import Path

import pytest

from actentra import Boundary
from actentra_core.identity import CallerContext, PrincipalType
from actentra_core.policy import load_policy_yaml
from actentra_core.receipts import ReceiptStore
from actentra_executors.fs import ExecutorError
from actentra_executors.http import PinningDNSResolver, ScopedHTTPExecutor, SSRFSafeRedirectHandler
from actentra_gateway.services import AppServices

_BASE_POLICY = """
version: 1
policy_id: "p11-11c-base"
defaults:
  verdict: deny
rules:
  - id: allow-read
    match:
      tool: "fs.read"
    verdict: allow
"""

_SCOPED_POST_POLICY = """
version: 1
policy_id: "p11-11c-scoped"
defaults:
  verdict: deny
rules:
  - id: require-post-read
    match:
      tool: "fs.read"
    verdict: allow_with_constraints
    constraints:
      require_postcondition: true
      require_claim: true
"""


def test_11c_scoped_policy_enforced_in_record_external_outcome_and_isolated_per_tenant(
    tmp_path: Path,
) -> None:
    """NEW-04: Tenant-scoped require_postcondition is enforced in record_external_outcome()."""
    store = ReceiptStore(tmp_path / "11c.db")
    svc = AppServices(Boundary(policy=load_policy_yaml(_BASE_POLICY), receipt_store=store))

    admin_a = CallerContext(
        principal_type=PrincipalType.AUTHENTICATED_OPERATOR,
        principal_id="admin-a",
        authenticated=True,
        trust_domain="gateway_operator",
        scopes=(
            "policy:manage",
            "crossings:propose",
            "crossings:claim",
            "crossings:outcome",
        ),
        allowed_agents=("*",),
        tenant_id="tenant-a",
        roles=("policy_admin", "security_admin"),
    )
    approver_a = CallerContext(
        principal_type=PrincipalType.AUTHENTICATED_OPERATOR,
        principal_id="approver-a",
        authenticated=True,
        trust_domain="gateway_operator",
        scopes=("policy:approve", "policy:activate"),
        allowed_agents=("*",),
        tenant_id="tenant-a",
        roles=("security_admin",),
    )
    agent_b = CallerContext(
        principal_type=PrincipalType.AUTHENTICATED_AGENT,
        principal_id="agent-b",
        authenticated=True,
        trust_domain="gateway_agent",
        scopes=("crossings:propose", "crossings:claim", "crossings:outcome"),
        allowed_agents=("agent-b",),
        tenant_id="tenant-b",
    )

    draft = svc.create_policy_draft(
        yaml_text=_SCOPED_POST_POLICY,
        scope_level="tenant",
        scope_target="tenant-a",
        caller_context=admin_a,
    )
    vid = draft["version_id"]
    svc.validate_policy_draft(vid, caller_context=admin_a)
    svc.submit_policy_for_approval(vid, caller_context=admin_a)
    svc.approve_policy_version(vid, caller_context=approver_a)
    svc.activate_policy_version(vid, caller_context=approver_a)

    # Tenant A: record_external_outcome without observation must fail closed
    sub_a = svc.submit_crossing(
        {
            "tool": "fs.read",
            "verb": "read",
            "resource": f"path:{tmp_path / 'a.txt'}",
            "params": {"path": str(tmp_path / "a.txt")},
            "session_id": "s-a",
            "agent_id": "agent-a",
            "execute": False,
        },
        caller_context=admin_a,
    )
    cl_a = svc.claim_crossing_for_execution(sub_a["crossing_id"], caller_context=admin_a)
    out_a = svc.record_external_outcome(
        sub_a["crossing_id"], status="success", claim_id=cl_a["claim_id"], caller_context=admin_a
    )
    assert out_a["code"] == "unverified_postcondition"

    # Tenant B: unaffected by Tenant A's scoped policy
    sub_b = svc.submit_crossing(
        {
            "tool": "fs.read",
            "verb": "read",
            "resource": f"path:{tmp_path / 'b.txt'}",
            "params": {"path": str(tmp_path / "b.txt")},
            "session_id": "s-b",
            "agent_id": "agent-b",
            "execute": False,
        },
        caller_context=agent_b,
    )
    cl_b = svc.claim_crossing_for_execution(sub_b["crossing_id"], caller_context=agent_b)
    out_b = svc.record_external_outcome(
        sub_b["crossing_id"], status="success", claim_id=cl_b["claim_id"], caller_context=agent_b
    )
    assert out_b["status"] == "recorded"


def test_11c_http_redirect_secret_headers_and_empty_allowed_hosts() -> None:
    """NEW-05: Custom secret headers stripped cross-origin, preserved same-origin; [] denies."""
    # Empty executor allowlist & empty constraint allowlist both deny
    ex_empty = ScopedHTTPExecutor(allowed_hosts=[])
    with pytest.raises(ExecutorError):
        ex_empty._check_host_allowed("api.example.com", {})

    ex = ScopedHTTPExecutor(allowed_hosts=("api.example.com",))
    ex._check_host_allowed("api.example.com", {})
    with pytest.raises(ExecutorError):
        ex._check_host_allowed("api.example.com", {"allowed_hosts": []})

    resolver = PinningDNSResolver()
    resolver.resolve_and_pin = lambda _h: "93.184.216.34"  # type: ignore[method-assign]

    # Same-origin redirect preserves headers
    handler_same = SSRFSafeRedirectHandler(
        validator=lambda _u: None,
        resolver=resolver,
        secret_header_names={"x-custom-secret"},
    )
    req_same = urllib.request.Request(
        "https://api.example.com/v1",
        headers={"Authorization": "Bearer t", "X-Api-Key": "k", "X-Custom-Secret": "s"},
    )
    next_same = handler_same.redirect_request(
        req_same, None, 302, "Found", {}, "https://api.example.com/v2"  # type: ignore[arg-type]
    )
    assert next_same is not None
    same_hdrs = {k.lower(): v for k, v in next_same.header_items()}
    assert same_hdrs.get("x-api-key") == "k"
    assert same_hdrs.get("x-custom-secret") == "s"

    # Cross-origin redirect strips Authorization, Cookie, X-Api-Key, and secret_header_names
    handler_cross = SSRFSafeRedirectHandler(
        validator=lambda _u: None,
        resolver=resolver,
        secret_header_names={"x-custom-secret"},
    )
    req_cross = urllib.request.Request(
        "https://api.example.com/v1",
        headers={
            "Authorization": "Bearer t",
            "Cookie": "c=1",
            "X-Api-Key": "k",
            "X-Custom-Secret": "s",
            "Accept": "application/json",
        },
    )
    next_cross = handler_cross.redirect_request(
        req_cross, None, 302, "Found", {}, "https://evil.example.org/steal"  # type: ignore[arg-type]
    )
    assert next_cross is not None
    cross_hdrs = {k.lower(): v for k, v in next_cross.header_items()}
    assert "authorization" not in cross_hdrs
    assert "cookie" not in cross_hdrs
    assert "x-api-key" not in cross_hdrs
    assert "x-custom-secret" not in cross_hdrs
    assert cross_hdrs.get("accept") == "application/json"
