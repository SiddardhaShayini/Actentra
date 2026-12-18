# Actentra — Phase 12: Controlled External Pilot Plan

**Target Candidate:** `actentra==0.1.0a1` (from `main` `27a78ac`)  
**Pilot Gate Status:** **APPROVED WITH RESTRICTIONS**  

---

## 1. Pilot Objective

Validate Actentra's deterministic policy enforcement, approval binding, postcondition verification, and auditability with a small cohort of technical external developers in controlled, non-production environments before considering Public Beta.

---

## 2. Pilot Eligibility & Supported Scope

- **Eligible Users:** Technical engineering teams capable of configuring YAML policies, reviewing SQLite WAL audit logs, and operating Python `3.12+` environments.
- **Supported Environments:**
  - **Linux (`ubuntu-latest` / kernel with Landlock):** Mode A (in-process SDK) and Mode B (Gateway + `LinuxNamespaceSandbox`).
  - **macOS (`macos-latest` with `sandbox-exec`):** Mode A and Mode B (`MacOSSeatbeltSandbox`).
  - **Windows 11 (`AMD64`):** Mode A and Mode B (`Win32RestrictedSandbox`, noting `os_enforces_fs_read_host=False`).
- **Supported Workflows:** Local workspace file operations (`LocalFSExecutor` + `WorkspaceFileVerifier`), read-only/scoped SQLite (`ScopedSQLiteExecutor`), SSRF-defended HTTP (`ScopedHTTPExecutor`), MCP stdio/HTTP mediation, and Python agent adapters.

---

## 3. Explicit Non-Goals & Restrictions

- **No Production or Regulated Data:** Pilot deployments must not process PII/PHI/PCI, production customer data, or high-value financial/infrastructure credentials.
- **No Multi-Tenant SaaS Hosting Claims:** Pilot is restricted to single-organization or isolated-tenant deployments; shared multi-tenant internet-facing SaaS is out of scope until external penetration testing is completed.
- **No Universal In-Process Sandbox Claim:** Mode A does not isolate untrusted arbitrary Python code running in the same interpreter process.

---

## 4. Deployment & Security Configuration Requirements

1. Install `actentra==0.1.0a1` in an isolated Python `3.12+` virtual environment.
2. Always configure `defaults.verdict: deny` (or `hold`) in policy YAML.
3. Enable `verify_postcondition=True` with `digest_match` / `absent` for mutating workspace operations.
4. For Mode B HTTP gateways: require mTLS (`require_client_cert=True`) or signed OIDC/Bearer tokens, disable `allow_unauthenticated_loopback`, and store secrets in `SecretsBroker` (never inline in YAML or prompts).
5. Back up the SQLite `receipts.db` (plus `-wal`/`-shm` or via SQLite online backup) and export periodic Ed25519 `CheckpointAnchor` bundles.

---

## 5. Operational Monitoring & Incident Handling

- **Monitoring:** Run `verify_log()` / `verify_audit_bundle()` periodically; alert on `reconciliation_required` lifecycles, `ActionBlockedError` spikes, or `unverified_postcondition` outcomes.
- **Incident Reporting:** Report security defects privately per [`SECURITY.md`](file:///d:/Actentra/SECURITY.md) with envelope, policy YAML, and environment details.
- **Rollback & Withdrawal:** Freeze execution immediately via `boundary.engine.freeze()` (kill switch), revoke active `SecretsBroker` credentials and `DelegationRegistry` grants, and preserve `receipts.db` for forensic review.
