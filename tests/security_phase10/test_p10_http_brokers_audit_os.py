"""Phase 10 Independent Security Re-Audit: HTTP, Brokers, Audit, Recovery & OS Isolation."""

from __future__ import annotations

import time
import urllib.request
from pathlib import Path

import pytest

from actentra import Boundary
from actentra.secrets import SecretsBroker, SecretsError
from actentra_core.checkpoints import verify_audit_bundle
from actentra_core.envelope import build_envelope
from actentra_core.policy import load_policy_yaml
from actentra_core.receipts import ReceiptStore
from actentra_core.verdict import Decision, Verdict
from actentra_executors.fs import ExecutorError, LocalFSExecutor
from actentra_executors.http import PinningDNSResolver, ScopedHTTPExecutor, SSRFSafeRedirectHandler
from actentra_executors.verifiers import WorkspaceFileVerifier
from actentra_gateway.isolation.base import WorkerCapabilityProfile
from actentra_gateway.isolation.win32_sandbox import Win32RestrictedSandbox


def test_p10_f20_http_host_intersection_and_new_secret_header_redirect_leak() -> None:
    """Verify F-20 host intersection & reproduce NEW-05: empty allowed_hosts=[] bypass and
    custom secret header leakage across cross-origin redirects."""
    ex = ScopedHTTPExecutor(allowed_hosts=("api.trusted.example",))
    with pytest.raises(ExecutorError):
        ex._check_host_allowed("evil.example", {"allowed_hosts": ["evil.example"]})

    # Stage 11C (NEW-05a): constraints={"allowed_hosts": []} denies all hosts!
    with pytest.raises(ExecutorError):
        ex._check_host_allowed("api.trusted.example", {"allowed_hosts": []})

    # F-20: Authorization/Cookie stripped on cross-origin redirect,
    # NEW-05b: custom X-Api-Key secret header is NOT stripped!
    resolver = PinningDNSResolver()
    resolver.resolve_and_pin = lambda host: "93.184.216.34"  # type: ignore[method-assign]
    handler = SSRFSafeRedirectHandler(validator=lambda _url: None, resolver=resolver)
    req = urllib.request.Request(
        "https://api.trusted.example/data",
        headers={
            "Authorization": "Bearer top-secret",
            "Cookie": "sid=secret",
            "X-Api-Key": "sk-custom-secret-123",
        },
    )
    new_req = handler.redirect_request(
        req,
        None,  # type: ignore[arg-type]
        302,
        "Found",
        {},  # type: ignore[arg-type]
        "https://attacker.example/steal",
    )
    assert new_req is not None
    low_hdrs = {k.lower(): v for k, v in new_req.header_items()}
    assert "authorization" not in low_hdrs
    assert "cookie" not in low_hdrs
    # Stage 11C (NEW-05b): X-Api-Key is also stripped on cross-origin redirect!
    assert "x-api-key" not in low_hdrs


def test_p10_f21_secrets_broker_dpapi_revocation_and_redaction(tmp_path: Path) -> None:
    """Verify F-21: SecretsBroker persists revocation across DPAPI reload & redacts revoked."""
    if not hasattr(__import__("sys"), "getwindowsversion"):
        pytest.skip("DPAPI test requires Windows")
    dpapi_file = tmp_path / "secrets.dpapi.json"
    broker = SecretsBroker(dpapi_store_path=dpapi_file)
    broker.set_secret("api_key", "super-secret-value-xyz", tenant_id="tenant-a")
    assert broker.get_secret("api_key", tenant_id="tenant-a") == "super-secret-value-xyz"
    assert broker.revoke_secret("api_key") is True
    assert "[REDACTED]" in broker.redact("leaked super-secret-value-xyz here")

    reloaded = SecretsBroker(dpapi_store_path=dpapi_file)
    meta = reloaded.get_metadata("api_key")
    assert meta is not None and meta.revoked is True
    with pytest.raises(SecretsError):
        reloaded.get_secret("api_key", tenant_id="tenant-a")


def test_p10_f23_f24_fs_extensions_and_verifier_fail_closed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Verify F-23 tuple/set allowed_extensions and F-24 fd_real is None fail-closed."""
    fs = LocalFSExecutor(workspace_root=tmp_path)
    target_path = tmp_path / "evil.exe"
    env = build_envelope(
        tool="fs.write",
        verb="write",
        resource=f"path:{target_path}",
        params={"path": str(target_path), "content": "x"},
        session_id="s1",
        agent_id="a1",
    )
    dec = Decision(
        verdict=Verdict.ALLOW_WITH_CONSTRAINTS,
        rule_id="r1",
        reason="ok",
        policy_version="v1",
        canonical_hash=env.canonical_hash,
        constraints={"allowed_extensions": (".txt", ".md")},
    )
    with pytest.raises(ExecutorError, match="extension '.exe' not in"):
        fs.execute(env, dec)

    target = tmp_path / "ok.txt"
    target.write_text("hello", encoding="utf-8")
    verifier = WorkspaceFileVerifier(tmp_path)
    monkeypatch.setattr("actentra_executors.verifiers._get_fd_real_path", lambda _fd: None)
    obs = verifier.verify(
        resource="path:ok.txt",
        claim="exists",
        crossing_id="cr-p10",
    )
    assert obs.status == "error"


def test_p10_f25_f26_audit_bundle_and_recovery(tmp_path: Path) -> None:
    """Verify F-25 multi-tenant audit bundle & tampering, and F-26 recovery/idempotency."""
    db = tmp_path / "audit.db"
    policy = load_policy_yaml(
        "version: 1\npolicy_id: 'p10-aud'\ndefaults:\n  verdict: deny\n"
        "rules:\n  - id: allow-read\n    match:\n      tool: 'fs.read'\n    verdict: allow\n"
    )
    b = Boundary(policy=policy, receipt_store=ReceiptStore(db), agent_id="agent-omega")

    from actentra_core.identity import CallerContext, PrincipalType

    ctx_omega = CallerContext(
        principal_type=PrincipalType.AUTHENTICATED_AGENT,
        principal_id="agent-omega",
        authenticated=True,
        trust_domain="gateway_agent",
        scopes=("crossings:propose", "crossings:execute"),
        allowed_agents=("agent-omega",),
        tenant_id="tenant-omega",
    )
    b.run(
        tool="fs.read",
        verb="read",
        resource=f"path:{tmp_path / 'hello.txt'}",
        params={"path": str(tmp_path / "hello.txt")},
        fn=lambda _e, _d: "ok",
        caller_context=ctx_omega,
    )
    recs = list(b.receipt_store.iter_records())
    bundle = {"receipts": [r.to_dict() for r in recs], "checkpoints": []}
    res_ok = verify_audit_bundle(bundle)
    assert res_ok.ok is True and res_ok.receipts_verified == len(recs), res_ok.errors

    tampered = dict(bundle)
    tampered_recs = [dict(r) for r in bundle["receipts"]]
    tampered_recs[-1]["tenant_id"] = "tenant-evil"
    tampered["receipts"] = tampered_recs
    res_bad = verify_audit_bundle(tampered)
    assert res_bad.ok is False

    from actentra_gateway.services import AppServices

    svc = AppServices(b)
    sub = svc.submit_crossing(
        {
            "tool": "fs.read",
            "verb": "read",
            "resource": f"path:{tmp_path / 'pending.txt'}",
            "params": {"path": str(tmp_path / "pending.txt")},
            "session_id": "s-p",
            "agent_id": "agent-omega",
            "execute": False,
        },
        caller_context=ctx_omega,
    )
    cid_p = sub["crossing_id"]
    recovered = b.receipt_store.recover_pending_outcomes()
    assert len(recovered) == 0

    b.receipt_store.transition_action_state(cid_p, "claimed", actor_id="p10-test")
    rec_actions = b.receipt_store.recover_system_state()
    assert rec_actions["actions_reconciled"] == 1
    lf = b.receipt_store.get_action_lifecycle(cid_p)
    assert lf is not None and lf.current_state == "reconciliation_required"

    rec1 = b.receipt_store.register_idempotency_key(
        idempotency_key="k-1",
        principal_id="p-1",
        canonical_hash="h-1",
        tool="fs.read",
        verb="read",
        crossing_id="c-1",
        ttl_seconds=1.0,
    )
    assert rec1 is None
    b.receipt_store.finalize_idempotency_key(
        idempotency_key="k-1",
        principal_id="p-1",
        crossing_id="c-1",
        status="completed",
        response={"ok": True},
    )
    conn = b.receipt_store._connect()
    conn.execute(
        "UPDATE idempotency_records SET expires_at = ? WHERE idempotency_key = 'k-1';",
        (time.time() - 10,),
    )
    conn.commit()
    conn.close()
    rec2 = b.receipt_store.register_idempotency_key(
        idempotency_key="k-1",
        principal_id="p-1",
        canonical_hash="h-1",
        tool="fs.read",
        verb="read",
        crossing_id="c-2",
        ttl_seconds=60.0,
    )
    assert rec2 is None  # Expired completed record was purged, fresh registration returned None


def test_p10_windows_native_sandbox_enforcement(tmp_path: Path) -> None:
    """Verify native Windows RestrictedToken + JobObject sandbox execution."""
    if not hasattr(__import__("sys"), "getwindowsversion"):
        pytest.skip("Windows native sandbox test")
    sb = Win32RestrictedSandbox()
    profile = WorkerCapabilityProfile(
        worker_id="w-p10",
        allowed_tools=("*",),
        workspace_root=tmp_path,
        temp_dir=tmp_path / "tmp",
        allow_network=False,
    )
    (tmp_path / "tmp").mkdir(exist_ok=True)
    proc = sb.spawn(
        [r"C:\Windows\System32\cmd.exe", "/c", "echo win32-sandbox-ok"],
        profile=profile,
        env=__import__("os").environ.copy(),
        cwd=tmp_path,
    )
    rc = proc.wait(timeout=10)
    out = proc.stdout.read() if proc.stdout is not None else b""
    proc.cleanup()
    assert rc == 0
    assert b"win32-sandbox-ok" in out
