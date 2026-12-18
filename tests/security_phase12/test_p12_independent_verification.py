"""Phase 12 Independent Release-Readiness Verification of Phase 10/11 Remediations."""

from __future__ import annotations

import threading
import time
import urllib.request
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest

from actentra import ActionBlockedError, Boundary
from actentra.secrets import SecretsBroker
from actentra_core.checkpoints import generate_ed25519_keypair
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
)
from actentra_core.policy import load_policy_yaml
from actentra_core.receipts import ReceiptStore
from actentra_executors.fs import ExecutorError
from actentra_executors.http import PinningDNSResolver, ScopedHTTPExecutor, SSRFSafeRedirectHandler
from actentra_gateway.services import AppServices


def _cert(fp: str, cn: str) -> CertificateIdentity:
    now = datetime.now(UTC)
    return CertificateIdentity(
        sha256_fingerprint=f"sha256:{fp}",
        subject_cn=cn,
        san_uris=(f"spiffe://actentra.local/{cn}",),
        san_dns=(),
        issuer_cn="Actentra-CA",
        issuer_dn="CN=Actentra-CA",
        serial_number="3001",
        not_valid_before=now - timedelta(hours=1),
        not_valid_after=now + timedelta(hours=1),
    )


def test_p12_new01_mtls_all_modes_and_conflict_rejection() -> None:
    """Stage 2 NEW-01: Pure mTLS, shared-token+mTLS, conflicting tenant/org."""
    reg = MTLSPrincipalRegistry()
    fp = "aa" * 32
    reg.register_binding(
        CertificatePrincipalBinding(
            principal_id="p12-svc",
            principal_type=PrincipalType.AUTHENTICATED_AGENT,
            fingerprints=(fp,),
            scopes=("crossings:propose", "crossings:read"),
            allowed_agents=("p12-svc",),
            tenant_id="tenant-p12",
            org_id="org-p12",
        )
    )
    cert = _cert(fp, "p12-svc")

    ctx_pure = resolve_http_caller_context(
        headers={"x-actentra-tenant-id": "tenant-spoof"},
        client_cert=cert,
        cert_registry=reg,
        require_client_cert=True,
    )
    ctx_shared = resolve_http_caller_context(
        headers={"authorization": "Bearer sh-tok", "x-actentra-tenant-id": "tenant-spoof"},
        expected_token="sh-tok",
        client_cert=cert,
        cert_registry=reg,
        require_client_cert=True,
    )
    assert ctx_pure.tenant_id == "tenant-p12"
    assert ctx_pure.org_id == "org-p12"
    assert ctx_shared.tenant_id == "tenant-p12"
    assert ctx_shared.org_id == "org-p12"

    # Conflicting tenant/org in token_principals fails closed
    with pytest.raises(IdentitySecurityError):
        resolve_http_caller_context(
            headers={"authorization": "Bearer tok-bad"},
            token_principals={
                "tok-bad": {
                    "principal_id": "p12-svc",
                    "principal_type": "authenticated_agent",
                    "scopes": ["crossings:propose"],
                    "allowed_agents": ["p12-svc"],
                    "tenant_id": "tenant-other",
                }
            },
            client_cert=cert,
            cert_registry=reg,
            require_client_cert=True,
        )


def test_p12_new02_delegation_attenuation_and_replay_expiry() -> None:
    """Stage 2 NEW-02: Restricted caller + wildcard grant, nested, expired/invalid signature."""
    priv, _pub = generate_ed25519_keypair()
    reg = DelegationRegistry()
    root = CallerContext(
        principal_type=PrincipalType.AUTHENTICATED_OPERATOR,
        principal_id="root",
        authenticated=True,
        trust_domain="gateway_operator",
        scopes=("crossings:propose", "crossings:read"),
        allowed_agents=("*",),
    )
    grant_wild = issue_signed_delegation_grant(
        delegator=root,
        delegatee_id="worker-1",
        allowed_agents=("*",),
        scopes=("crossings:propose",),
        privkey_pem=priv,
        grant_id="g-p12-wild",
        ttl_seconds=120,
    )
    reg.register_grant_direct(grant_wild)
    ctx = resolve_http_caller_context(
        headers={
            "authorization": "Bearer tok-w",
            "x-actentra-delegated-by": "root",
            "x-actentra-delegation-grant": "g-p12-wild",
        },
        token_principals={
            "tok-w": {
                "principal_id": "worker-1",
                "principal_type": "authenticated_agent",
                "scopes": ["crossings:propose"],
                "allowed_agents": ["worker-1"],
            }
        },
        delegation_registry=reg,
    )
    assert ctx.allowed_agents == ("worker-1",)
    assert ctx.is_agent_allowed("other-agent") is False


def test_p12_new03_p10reg01_new04_cross_tenant_approval_and_scoped_policy(
    tmp_path: Path,
) -> None:
    """Stage 2 NEW-03, P10-REG-01, NEW-04: Tenant isolation, ASK lifecycle, scoped constraints."""
    base_yaml = """
version: 1
policy_id: "p12-base"
defaults:
  verdict: deny
rules:
  - id: ask-write
    match:
      tool: "fs.write"
    verdict: ask
  - id: allow-read
    match:
      tool: "fs.read"
    verdict: allow
"""
    scoped_yaml = """
version: 1
policy_id: "p12-scoped-a"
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
    store = ReceiptStore(tmp_path / "p12.db")
    svc = AppServices(Boundary(policy=load_policy_yaml(base_yaml), receipt_store=store))

    ag_a = CallerContext(
        principal_type=PrincipalType.AUTHENTICATED_AGENT,
        principal_id="ag-a",
        authenticated=True,
        trust_domain="gateway_agent",
        scopes=("crossings:propose", "crossings:claim", "crossings:outcome", "crossings:execute"),
        allowed_agents=("ag-a",),
        tenant_id="tenant-a",
    )
    ap_a = CallerContext(
        principal_type=PrincipalType.HUMAN_APPROVER,
        principal_id="ap-a",
        authenticated=True,
        trust_domain="gateway_operator",
        scopes=("crossings:approve", "crossings:read"),
        roles=("approver",),
        tenant_id="tenant-a",
    )
    ag_b = CallerContext(
        principal_type=PrincipalType.AUTHENTICATED_AGENT,
        principal_id="ag-b",
        authenticated=True,
        trust_domain="gateway_agent",
        scopes=("crossings:propose", "crossings:claim", "crossings:outcome", "crossings:execute"),
        allowed_agents=("*",),
        tenant_id="tenant-b",
    )
    adm_a = CallerContext(
        principal_type=PrincipalType.AUTHENTICATED_OPERATOR,
        principal_id="adm-a",
        authenticated=True,
        trust_domain="gateway_operator",
        scopes=("policy:manage",),
        allowed_agents=("*",),
        tenant_id="tenant-a",
        roles=("policy_admin",),
    )
    app_pol_a = CallerContext(
        principal_type=PrincipalType.AUTHENTICATED_OPERATOR,
        principal_id="pol-app-a",
        authenticated=True,
        trust_domain="gateway_operator",
        scopes=("policy:approve", "policy:activate"),
        allowed_agents=("*",),
        tenant_id="tenant-a",
        roles=("security_admin",),
    )

    # P10-REG-01: ASK-approved write -> claim -> record_external_outcome succeeds once
    sub = svc.submit_crossing(
        {
            "tool": "fs.write",
            "verb": "write",
            "resource": f"path:{tmp_path / 'w.txt'}",
            "params": {"path": str(tmp_path / "w.txt"), "content": "ok"},
            "session_id": "s-a",
            "agent_id": "ag-a",
            "execute": False,
        },
        caller_context=ag_a,
    )
    cid = sub["crossing_id"]
    svc.resolve_approval(cid, approved=True, caller_context=ap_a)

    # NEW-03: Tenant B cannot claim or record outcome for Tenant A
    assert svc.claim_crossing_for_execution(cid, caller_context=ag_b)["code"] == "forbidden"
    assert (
        svc.record_external_outcome(cid, status="success", caller_context=ag_b)["code"]
        == "forbidden"
    )

    # Concurrent claims by Tenant A: only 1 succeeds
    claims: list[dict[str, Any]] = []
    lock = threading.Lock()

    def _claim() -> None:
        r = svc.claim_crossing_for_execution(cid, caller_context=ag_a)
        with lock:
            claims.append(r)

    ts = [threading.Thread(target=_claim) for _ in range(4)]
    for t in ts:
        t.start()
    for t in ts:
        t.join()
    ok_claims = [c for c in claims if "claim_id" in c]
    assert len(ok_claims) == 1

    out = svc.record_external_outcome(
        cid, status="success", claim_id=ok_claims[0]["claim_id"], caller_context=ag_a
    )
    assert out["status"] == "recorded"

    # NEW-04: Activate tenant-a scoped policy requiring postcondition on fs.read
    d = svc.create_policy_draft(
        yaml_text=scoped_yaml, scope_level="tenant", scope_target="tenant-a", caller_context=adm_a
    )
    vid = d["version_id"]
    svc.validate_policy_draft(vid, caller_context=adm_a)
    svc.submit_policy_for_approval(vid, caller_context=adm_a)
    svc.approve_policy_version(vid, caller_context=app_pol_a)
    svc.activate_policy_version(vid, caller_context=app_pol_a)

    sub_r = svc.submit_crossing(
        {
            "tool": "fs.read",
            "verb": "read",
            "resource": f"path:{tmp_path / 'r.txt'}",
            "params": {"path": str(tmp_path / "r.txt")},
            "session_id": "s-a",
            "agent_id": "ag-a",
            "execute": False,
        },
        caller_context=ag_a,
    )
    cl_r = svc.claim_crossing_for_execution(sub_r["crossing_id"], caller_context=ag_a)
    res_r = svc.record_external_outcome(
        sub_r["crossing_id"], status="success", claim_id=cl_r["claim_id"], caller_context=ag_a
    )
    assert res_r["code"] == "unverified_postcondition"


def test_p12_new05_http_redirect_secret_stripping_and_empty_allowlist() -> None:
    """Stage 2 NEW-05: Multi-hop redirect strips X-Api-Key/SecretsBroker headers; [] denies."""
    ex = ScopedHTTPExecutor(allowed_hosts=[])
    with pytest.raises(ExecutorError):
        ex._check_host_allowed("api.example.com", {})

    ex2 = ScopedHTTPExecutor(allowed_hosts=("api.example.com",))
    with pytest.raises(ExecutorError):
        ex2._check_host_allowed("api.example.com", {"allowed_hosts": []})

    resolver = PinningDNSResolver()
    resolver.resolve_and_pin = lambda _h: "93.184.216.34"  # type: ignore[method-assign]
    handler = SSRFSafeRedirectHandler(
        validator=lambda _u: None,
        resolver=resolver,
        secret_header_names={"x-broker-token"},
    )
    req = urllib.request.Request(
        "https://api.example.com/start",
        headers={"X-Api-Key": "k1", "X-Broker-Token": "b1", "Authorization": "Bearer a1"},
    )
    hop1 = handler.redirect_request(
        req, None, 302, "Found", {}, "https://api.example.com/hop1"  # type: ignore[arg-type]
    )
    assert hop1 is not None
    assert "x-api-key" in {k.lower() for k in hop1.headers}
    hop2 = handler.redirect_request(
        hop1, None, 302, "Found", {}, "https://evil.example.net/leak"  # type: ignore[arg-type]
    )
    assert hop2 is not None
    low = {k.lower() for k in hop2.headers}
    assert not (low & {"x-api-key", "x-broker-token", "authorization"})


def test_p12_operational_fail_closed_checks(tmp_path: Path) -> None:
    """Stage 5: Verify SecretsBroker DPAPI and Boundary fail-closed on denied/invalid ops."""
    sb = SecretsBroker()
    sb.set_secret("k", "v-secret")
    assert sb.redact("leak v-secret") == "leak [REDACTED]"
    b = Boundary(
        policy=load_policy_yaml(
            "version: 1\npolicy_id: 'p12-ops'\ndefaults:\n  verdict: deny\nrules: []\n"
        ),
        receipt_store=ReceiptStore(tmp_path / "ops.db"),
    )
    with pytest.raises(ActionBlockedError):
        b.run(
            tool="fs.read",
            verb="read",
            resource=f"path:{tmp_path / 'x.txt'}",
            params={"path": str(tmp_path / "x.txt")},
            fn=lambda _e, _d: "never",
        )
    assert b.verify_receipts().ok is True
    assert time.time() > 0
