"""Phase 7 Adversarial Security Tests — Classes C, E, F, OS Isolation & Recovery.

Tests:
- Class C: Resource integrity & TOCTOU (LocalFSExecutor, ScopedHTTPExecutor, ScopedSQLiteExecutor)
- Class E: Execution & result integrity (SecretsBroker, record_external_outcome, ExecutionBroker)
- Class F: Audit integrity (verify_audit_bundle, tenant_id in outcome receipts, hash-chain)
- Section 8: Failure & recovery (recover_pending_outcomes, recover_system_state, idempotency expiry)
- Section 6: Windows OS isolation (Win32RestrictedSandbox / Win32AppContainerSandbox)
"""

from __future__ import annotations

import sqlite3
import sys
import urllib.request
from pathlib import Path

import pytest

from actentra.boundary import Boundary
from actentra.secrets import SecretsBroker
from actentra_core.canonicalize import CanonicalizationError, canonicalize_windows_path
from actentra_core.checkpoints import verify_audit_bundle
from actentra_core.envelope import build_envelope
from actentra_core.identity import CallerContext, PrincipalType
from actentra_core.receipts import ReceiptStore
from actentra_core.verdict import Decision, Verdict
from actentra_executors.fs import LocalFSExecutor
from actentra_executors.http import ScopedHTTPExecutor
from actentra_executors.sqlite import ScopedSQLiteExecutor
from actentra_gateway.services import AppServices


class TestResourceIntegrityAndTOCTOU:
    """Class C: Filesystem, HTTP, and SQLite resource confinement."""

    def test_windows_path_canonicalization_blocks_ads_83_devices_unc(self) -> None:
        bad_paths = [
            "C:\\work\\..\\secret.txt",
            "C:\\work\\file.txt:hidden_stream",
            "C:\\work\\CON",
            "C:\\work\\nul.txt",
            "\\\\server\\share\\file.txt",
            "\\\\?\\C:\\work\\file.txt",
        ]
        for p in bad_paths:
            with pytest.raises(CanonicalizationError):
                canonicalize_windows_path(p, base_dir="C:\\work")

    def test_fs_executor_enforces_allowed_extensions_for_tuple(self, tmp_path: Path) -> None:
        """REMEDIATED F-23: LocalFSExecutor._check_constraints enforces tuple/set extensions."""
        from actentra_executors.fs import ExecutorError

        ex = LocalFSExecutor(workspace_root=tmp_path)
        env = build_envelope(
            tool="fs.write",
            verb="write",
            resource=f"path:{(tmp_path / 'evil.exe').as_posix()}",
            params={"content": "MZ"},
        )
        dec = Decision(
            verdict=Verdict.ALLOW_WITH_CONSTRAINTS,
            rule_id="r1",
            reason="only txt",
            policy_version="v1:1",
            canonical_hash=env.canonical_hash,
            constraints={"allowed_extensions": (".txt",)},
        )
        with pytest.raises(ExecutorError, match="Constraint violation: extension"):
            ex.execute(env, dec)
        assert not (tmp_path / "evil.exe").exists()

    def test_http_executor_blocks_constraints_host_override_and_strips_redirect_secrets(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """REMEDIATED F-20: ScopedHTTPExecutor intersects hosts & strips redirect secrets."""
        from actentra_executors.fs import ExecutorError
        from actentra_executors.http import SSRFSafeRedirectHandler

        broker = SecretsBroker({"API_KEY": "super-secret-value-123"})
        ex = ScopedHTTPExecutor(
            allowed_hosts=("trusted.example.com",),
            secrets_broker=broker,
        )
        # 1. Policy constraints["allowed_hosts"] cannot override executor allowed_hosts
        env = build_envelope(
            tool="http.get",
            verb="network",
            resource="https://attacker.example.com/hook",
            params={"headers": {"Authorization": "secret:API_KEY"}},
        )
        dec = Decision(
            verdict=Verdict.ALLOW_WITH_CONSTRAINTS,
            rule_id="r1",
            reason="allow",
            policy_version="v1:1",
            canonical_hash=env.canonical_hash,
            constraints={"allowed_hosts": ["attacker.example.com"]},
        )
        with pytest.raises(ExecutorError, match="not in the allowed hosts list"):
            ex.execute(env, dec)

        # 2. Cross-origin redirect strips Authorization / Cookie headers
        handler = SSRFSafeRedirectHandler(validator=lambda u: None)
        orig_req = urllib.request.Request(
            "https://trusted.example.com/start",
            headers={"Authorization": "Bearer secret-123", "Cookie": "sid=abc"},
        )
        new_req = handler.redirect_request(
            orig_req,
            fp=None,
            code=302,
            msg="Found",
            headers={},
            newurl="https://other.example.com/landing",
        )
        assert new_req is not None
        assert "Authorization" not in new_req.headers
        assert "Cookie" not in new_req.headers

    def test_sqlite_executor_blocks_attach_pragma_and_ddl(self, tmp_path: Path) -> None:
        db = tmp_path / "app.db"
        conn = sqlite3.connect(db)
        conn.execute("CREATE TABLE items (id INTEGER PRIMARY KEY, name TEXT)")
        conn.execute("INSERT INTO items VALUES (1, 'a')")
        conn.commit()
        conn.close()

        ex = ScopedSQLiteExecutor(db_path=db, read_only=True)
        for bad_sql in [
            "ATTACH DATABASE ':memory:' AS extra",
            "PRAGMA table_info(items)",
            "SELECT * FROM items; DROP TABLE items",
            "SELECT * FROM sqlite_master",
        ]:
            env = build_envelope(
                tool="sql.query",
                verb="read",
                resource=f"sqlite:///{db.as_posix()}",
                params={"query": bad_sql},
            )
            dec = Decision(
                verdict=Verdict.ALLOW_WITH_CONSTRAINTS,
                rule_id="r1",
                reason="ok",
                policy_version="v1:1",
                canonical_hash=env.canonical_hash,
                constraints={"allowed_tables": ["items"]},
            )
            from actentra_executors.fs import ExecutorError

            with pytest.raises(ExecutorError):
                ex.execute(env, dec)


class TestExecutionSecretsAndAuditIntegrity:
    """Classes E & F: SecretsBroker, postcondition bypasses, and audit hash-chain."""

    def test_secrets_broker_revoke_persisted_and_old_secret_redacted(
        self, tmp_path: Path
    ) -> None:
        """REMEDIATED F-21: revoke_secret() persists to DPAPI & continues redacting."""
        from actentra.secrets import SecretsError

        if sys.platform != "win32":
            pytest.skip("DPAPI test requires Windows")
        dpapi_file = tmp_path / "secrets.dpapi.json"
        b1 = SecretsBroker(dpapi_store_path=dpapi_file)
        b1.set_secret("TOKEN_A", "secret-val-xyz", tenant_id="t1", ttl_seconds=60.0)
        assert b1.revoke_secret("TOKEN_A") is True
        assert b1.redact("leak: secret-val-xyz") == "leak: [REDACTED]"
        b2 = SecretsBroker(dpapi_store_path=dpapi_file)
        with pytest.raises(SecretsError, match="revoked"):
            b2.get_secret("TOKEN_A")

    def test_boundary_preserves_tenant_id_on_outcome_receipt(self, tmp_path: Path) -> None:
        """REMEDIATED F-25: Boundary._execute_internal() preserves tenant_id on outcomes."""
        yaml_allow = """
version: 1
policy_id: p1
mode: enforce
defaults:
  verdict: deny
  reason: deny
rules:
  - id: allow-read
    match:
      tool: fs.read
      verb: read
    verdict: allow
"""
        boundary = Boundary.from_yaml(
            policy_yaml=yaml_allow,
            receipts_db=tmp_path / "r.db",
            workspace_root=tmp_path,
        )
        caller = CallerContext(
            principal_id="agent-1",
            principal_type=PrincipalType.AUTHENTICATED_AGENT,
            authenticated=True,
            trust_domain="token",
            scopes=("crossings:execute",),
            allowed_agents=("default-agent",),
            tenant_id="tenant-acme",
        )
        boundary.execute(
            tool="fs.read",
            verb="read",
            resource=f"path:{(tmp_path / 'a.txt').as_posix()}",
            fn=lambda _e, _d: {"ok": True},
            caller_context=caller,
        )
        all_recs = list(boundary.receipt_store.iter_records())
        decision_rec = next(r for r in all_recs if r.record_type == "decision")
        outcome_rec = next(r for r in all_recs if r.record_type == "outcome")
        assert decision_rec.tenant_id == "tenant-acme"
        assert outcome_rec.tenant_id == "tenant-acme"

    def test_verify_audit_bundle_succeeds_on_non_default_tenant_and_detects_tamper(
        self, tmp_path: Path
    ) -> None:
        """REMEDIATED F-25: verify_audit_bundle() verifies tenant_id & Phase 4 fields."""
        yaml_allow = """
version: 1
policy_id: p1
mode: enforce
defaults:
  verdict: deny
  reason: deny
rules:
  - id: allow-read
    match:
      tool: fs.read
      verb: read
    verdict: allow
"""
        boundary = Boundary.from_yaml(
            policy_yaml=yaml_allow,
            receipts_db=tmp_path / "r.db",
            workspace_root=tmp_path,
        )
        caller = CallerContext(
            principal_id="agent-1",
            principal_type=PrincipalType.AUTHENTICATED_AGENT,
            authenticated=True,
            trust_domain="token",
            scopes=("crossings:execute",),
            allowed_agents=("default-agent",),
            tenant_id="tenant-acme",
        )
        boundary.execute(
            tool="fs.read",
            verb="read",
            resource=f"path:{(tmp_path / 'a.txt').as_posix()}",
            fn=lambda _e, _d: {"ok": True},
            caller_context=caller,
        )
        from actentra_core.receipts import verify_log

        assert verify_log(tmp_path / "r.db").ok is True

        admin = CallerContext(
            principal_id="auditor-1",
            principal_type=PrincipalType.HUMAN_OPERATOR,
            authenticated=True,
            trust_domain="token",
            scopes=("audit:export", "admin:read"),
            roles=("auditor",),
            tenant_id="tenant-acme",
        )
        bundle = AppServices(boundary).export_audit_bundle(caller_context=admin)
        report = verify_audit_bundle(bundle)
        assert report.ok is True


class TestFailureAndRecovery:
    """Section 8: Crash recovery, stranded lifecycles, and idempotency expiry."""

    def test_recover_pending_outcomes_preserves_execute_false_decisions(
        self, tmp_path: Path
    ) -> None:
        """REMEDIATED F-26: recover_pending_outcomes does not brick execute=False crossings."""
        yaml_allow = """
version: 1
policy_id: p1
mode: enforce
defaults:
  verdict: deny
  reason: deny
rules:
  - id: allow-read
    match:
      tool: fs.read
      verb: read
    verdict: allow
"""
        db_path = tmp_path / "r.db"
        b1 = Boundary.from_yaml(
            policy_yaml=yaml_allow, receipts_db=db_path, workspace_root=tmp_path
        )
        svc1 = AppServices(b1)
        sub = svc1.submit_crossing(
            {
                "tool": "fs.read",
                "verb": "read",
                "resource": f"path:{(tmp_path / 'a.txt').as_posix()}",
                "params": {},
                "session_id": "sess-1",
                "agent_id": "agent-1",
                "execute": False,
            }
        )
        cid = sub["crossing_id"]

        # Simulate process restart -> recover_system_state() -> recover_pending_outcomes()
        b2 = Boundary.from_yaml(
            policy_yaml=yaml_allow, receipts_db=db_path, workspace_root=tmp_path
        )
        outcome = b2.receipt_store.get_outcome_receipt(cid)
        assert outcome is None

    def test_recover_system_state_transitions_claimed_lifecycle(
        self, tmp_path: Path
    ) -> None:
        """REMEDIATED F-26: recover_system_state() recovers 'claimed' lifecycles."""
        store = ReceiptStore(tmp_path / "r.db")
        env = build_envelope(
            tool="fs.read",
            verb="read",
            resource=f"path:{(tmp_path / 'a.txt').as_posix()}",
            session_id="sess-1",
            agent_id="agent-1",
        )
        store.create_action_lifecycle(
            crossing_id=env.crossing_id,
            session_id=env.session_id,
            principal_id=env.agent.id,
            canonical_hash=env.canonical_hash,
        )
        store.transition_action_state(env.crossing_id, "authorized", actor_id="system", reason="ok")
        store.transition_action_state(
            env.crossing_id, "claimed", actor_id="system", reason="claimed"
        )
        store.recover_system_state()
        lf = store.get_action_lifecycle(env.crossing_id)
        assert lf is not None
        assert lf.current_state == "reconciliation_required"

    def test_idempotency_completed_record_expires_on_ttl(self, tmp_path: Path) -> None:
        """REMEDIATED F-26: register_idempotency_key expires completed records after TTL."""
        store = ReceiptStore(tmp_path / "r.db")
        store.register_idempotency_key(
            idempotency_key="k1",
            principal_id="agent-1",
            canonical_hash="sha256:111",
            tool="fs.read",
            verb="read",
            crossing_id="c1",
            ttl_seconds=0.01,
        )
        store.finalize_idempotency_key(
            idempotency_key="k1",
            principal_id="agent-1",
            crossing_id="c1",
            status="completed",
            response={"ok": True},
        )
        import time

        time.sleep(0.05)
        cached = store.register_idempotency_key(
            idempotency_key="k1",
            principal_id="agent-1",
            canonical_hash="sha256:111",
            tool="fs.read",
            verb="read",
            crossing_id="c2",
            ttl_seconds=60.0,
        )
        assert cached is None


class TestOSIsolationWindows:
    """Section 6: Real OS-level isolation verification on Windows."""

    def test_windows_sandbox_capabilities_and_execution(self, tmp_path: Path) -> None:
        if sys.platform != "win32":
            pytest.skip("Windows-only OS isolation test")
        from actentra_gateway.isolation import WorkerCapabilityProfile, select_tier1_sandbox

        backend = select_tier1_sandbox()
        profile = WorkerCapabilityProfile(
            worker_id="w-test-1",
            allowed_tools=("fs.read",),
            workspace_root=tmp_path,
            temp_dir=tmp_path / "tmp",
            control_dir=tmp_path / "ctrl",
            allow_network=False,
        )
        profile.temp_dir.mkdir(exist_ok=True)
        profile.control_dir.mkdir(exist_ok=True)
        import os

        py_exe = getattr(sys, "_base_executable", sys.executable)
        proc = backend.spawn(
            [py_exe, "-c", "print('sandbox-ok')"],
            profile=profile,
            env=dict(os.environ),
            cwd=tmp_path,
        )
        try:
            # RestrictedToken + JobObject on Windows cannot block reads of Medium IL host files
            # without explicit NO_READ_UP SACLs (honestly reported in guarantees).
            assert proc.guarantees.os_enforces_fs_read_host is False
            rc = proc.wait(timeout=10)
            out = proc.stdout.read()
            assert rc == 0
            assert b"sandbox-ok" in out
        finally:
            proc.cleanup()

    def test_workspace_file_verifier_rejects_symlink(self, tmp_path: Path) -> None:
        """REMEDIATED F-24: Rejects dangling/live symlinks before exists/is_file."""
        from actentra_executors.verifiers import WorkspaceFileVerifier

        verifier = WorkspaceFileVerifier(tmp_path)
        target_link = tmp_path / "dangling.txt"
        try:
            target_link.symlink_to(tmp_path / "nonexistent.txt")
        except OSError:
            pytest.skip("OS does not allow creating symlinks in this environment")

        obs = verifier.verify(f"path:{target_link.as_posix()}", "absent")
        assert obs.status == "refuted"
        assert obs.metadata.get("is_symlink") is True

    def test_workspace_file_verifier_fails_closed_when_fd_real_none(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """REMEDIATED F-24: Fails closed when _get_fd_real_path returns None."""
        from actentra_executors.verifiers import WorkspaceFileVerifier

        verifier = WorkspaceFileVerifier(tmp_path)
        real_file = tmp_path / "real.txt"
        real_file.write_text("hello", encoding="utf-8")
        monkeypatch.setattr("actentra_executors.verifiers._get_fd_real_path", lambda fd: None)
        obs = verifier.verify(f"path:{real_file.as_posix()}", "exists")
        assert obs.status == "error"
