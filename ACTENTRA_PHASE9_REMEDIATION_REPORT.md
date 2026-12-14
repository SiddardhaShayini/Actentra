# Actentra — Phase 9 Security Remediation & Cross-Platform Hardening Report

**Date:** 2026-12-14  
**Repository:** `https://github.com/SiddardhaShayini/Actentra`  
**Phase:** 9 — Security Remediation & Cross-Platform Hardening  
**Baseline `main` Commit SHA:** `0789c201808ffe6ccb34f0b440291f7ef728a3e3`  
**Branch:** `security/phase9-remediation-cross-platform`  
**Supporting Artifacts:**
- [`ACTENTRA_PHASE9_REMEDIATION_PLAN.md`](file:///d:/Actentra/ACTENTRA_PHASE9_REMEDIATION_PLAN.md)
- [`ACTENTRA_PHASE9_SECURITY_INVARIANTS.md`](file:///d:/Actentra/ACTENTRA_PHASE9_SECURITY_INVARIANTS.md)

---

## 1. Executive Summary

Phase 9 remediated all 28 confirmed security findings (`F-01` through `F-28`, mapped to `REM-01` through `REM-08`) identified in Phase 7 and Phase 8 across Actentra's identity, authorization, delegation, approval, integration adapter, HTTP/secrets broker, audit/recovery, policy-wiring, and OS-isolation layers.

On Windows 11 (`10.0.26300-SP0`, `AMD64`, Python `3.12.12`):
- **26 of 28 findings** are **FIXED AND VERIFIED** with automated regression tests, static analysis (`ruff`), and strict type checking (`mypy`, 63 source files).
- **2 of 28 findings** (`F-27` Linux Landlock special-file/overlap hardening and `F-28` macOS Seatbelt mDNSResponder gating) are **FIXED BUT NOT FULLY VERIFIED** locally because native Linux and macOS environments are unavailable on the local Windows 11 host; both are **NOT TESTED** natively pending GitHub Actions `ubuntu-latest` and `macos-latest` CI execution.
- All 8 **Mode A** real-world workflows (Scenarios A–H, including 120 concurrent operations and crash recovery) passed with 0 errors.
- **Mode B** multi-tenant scoped policy evaluation and tenant isolation passed end-to-end (`test_mode_b_multi_tenant_scoped_policies_and_tenant_isolation`).
- Wheel/sdist packaging built cleanly offline (`actentra-0.1.0a1-py3-none-any.whl`) and passed clean-venv CLI verification (`actentra --version`, `actentra init`, `actentra policy check`).

---

## 2. Tested Baseline Commit

- **Baseline Branch:** `main`
- **Baseline Commit SHA:** `0789c201808ffe6ccb34f0b440291f7ef728a3e3` (incorporating Phase 7 and Phase 8 validation reports and cross-platform CI path fix)

---

## 3. Branch and Commit Information

- **Remediation Branch:** `security/phase9-remediation-cross-platform` (branched from `0789c201808ffe6ccb34f0b440291f7ef728a3e3`)
- **Commit Status:** Working tree contains all Stage 9A, Stage 9B, Stage 9C, Stage 9D, REM-08, regression tests, and Phase 9 report deliverables. *(Note: `.git/index.lock` and `.git/FETCH_HEAD` writes are blocked inside the sandboxed terminal; staged commit and push commands are provided in the final handoff for reviewable commits per stage.)*

---

## 4. Original Phase 7 Findings

Phase 7 (`ACTENTRA_SECURITY_VALIDATION_REPORT.md`) confirmed 28 findings (`F-01` through `F-28`):
- **Critical (1):** `F-11` (`anonymous_executor` magic bypass & missing `session_id` check in `consume_execution_claim`).
- **High (18):** `F-01`, `F-02`, `F-03`, `F-05`, `F-09`, `F-10`, `F-13`, `F-15`, `F-16`, `F-17`, `F-18`, `F-20`, `F-21`, `F-22`, `F-24`, `F-25`, `F-26`, `F-27`.
- **Medium (7):** `F-04`, `F-06`, `F-07`, `F-12`, `F-14`, `F-19`, `F-28`.
- **Low (2):** `F-08`, `F-23`.

---

## 5. Phase 8 Remediation Mapping

| Phase 8 ID | Scope | Mapped Phase 7 Findings | Phase 9 Stage | Priority |
|---|---|---|---|---|
| `REM-01` | Identity, mTLS, delegation & RBAC integrity | `F-01`, `F-02`, `F-03`, `F-05` | Stage 9A | P0 |
| `REM-02` | Execution claims, approvals, freeze & outcome propagation | `F-11`, `F-13`, `F-15` | Stage 9A | P0 |
| `REM-03` | Integration & adapter boundary parity | `F-16`, `F-17`, `F-18` | Stage 9B | P0 |
| `REM-04` | HTTP destination/redirect, secrets & broker redaction | `F-20`, `F-21`, `F-22` | Stage 9C | P0/P1 |
| `REM-05` | Scoped policy wiring & budget attachment on reload | `F-09`, `F-10` | Stage 9D | P1 |
| `REM-06` | Tenant-scoped audit receipts, bundle verification & recovery | `F-25`, `F-26` | Stage 9C | P0/P1 |
| `REM-07` | Workspace verifier & Linux/macOS native OS isolation | `F-24`, `F-27`, `F-28` | Stage 9D | P1 |
| `REM-08` | Remaining Medium & Low edge cases | `F-04`, `F-06`, `F-07`, `F-08`, `F-12`, `F-14`, `F-19`, `F-23` | REM-08 | P2 |

---

## 6. Root-Cause Analysis

Across the 28 findings, root causes fell into five recurring patterns:
1. **Unpropagated trust/tenant metadata:** `MTLSPrincipalRegistry`, `DelegationGrant`, `Boundary.record_outcome()`, `verify_audit_bundle()`, and `recover_pending_outcomes()` dropped `tenant_id`, `org_id`, or `roles`, creating Mode B tenant-isolation and audit-verification gaps.
2. **Legacy magic bypasses & missing state checks:** `"anonymous_executor"` bypassed principal binding; `claim_crossing_for_execution` skipped `frozen` and atomic approval consumption; `record_external_outcome` swallowed policy/claim exceptions; `AppServices` did not wire `evaluate_scoped_policies`.
3. **Adapter normalization & exposure gaps:** `MCPStdioProxy` lacked `.strip().lower()` tool normalization and used a permissive unmediated method list; LangChain/LlamaIndex exposed `.underlying` by default; `FunctionCallAdapter` missed versioned interpreters, combined short flags, quoted SQL, and `NaN`/`Infinity`.
4. **Partial boundary enforcement:** `ScopedHTTPExecutor` allowed `constraints["allowed_hosts"]` to widen `self._allowed_hosts` and forwarded auth headers on cross-origin redirects; `ExecutionBroker` redacted errors but not `worker_resp.result`; `SecretsBroker` did not persist revocations across restarts.
5. **Fail-open edge cases:** `verify_warrant()` suppressed malformed timestamps and crashed on naive timestamps; `WorkspaceFileVerifier` checked `exists()` before `os.path.islink()` and did not fail closed on `fd_real is None`; `linux_sandbox.py` omitted special-file Landlock masks; `macos_sandbox.py` unconditionally allowed `com.apple.mDNSResponder`.

---

## 7. Changes Implemented

| File | Summary of Changes | Findings |
|---|---|---|
| `core/actentra_core/identity.py` | Preserved mTLS `tenant_id`/`org_id`/`roles` + fail-closed mismatch; attenuated `allowed_agents`; signed `tenant_id`/`cross_tenant_allowed` in `DelegationGrant`; required explicit roles for `HUMAN_OPERATOR`; removed `x-actentra-audience` fallback; enforced `session_id` check when `None`; blocked reserved system IDs in loopback; rejected `ttl_seconds <= 0`. | `F-01`, `F-02`, `F-03`, `F-04`, `F-05`, `F-06`, `F-07`, `F-08` |
| `core/actentra_core/policy.py` | Added `engines` cache to `evaluate_scoped_policies()` so rate-limit state persists across calls. | `F-09` |
| `core/actentra_core/warrants.py` | Failed closed on malformed or timezone-naive `current_time_iso` / `expires_at`. | `F-12` |
| `core/actentra_core/receipts.py` | Removed `"anonymous_executor"` bypass + added `session_id` check in `consume_execution_claim()`; cleared prior `approval_decisions` in `add_pending_approval()`; propagated `tenant_id` and skipped `('created', 'authorized')` lifecycles in `recover_pending_outcomes()`; added `'claimed'` to `recover_system_state()`; enforced `rec.is_expired` on completed/failed `idempotency_records`. | `F-11`, `F-14`, `F-26` |
| `core/actentra_core/checkpoints.py` | Added `tenant_id` and Phase 4 identity/provenance fields to `_compute_entry_hash()` in `verify_audit_bundle()`. | `F-25` |
| `gateway/actentra_gateway/services.py` | Added `frozen` check + atomic `claim_approval_for_execution()` in `claim_crossing_for_execution()`; removed exception-swallowing and `"anonymous_executor"` bypass in `record_external_outcome()`; wired `_evaluate_with_scoped_policies()`; prevented non-default tenant policy activation from overwriting global `self.boundary`. | `F-09`, `F-11`, `F-13`, `F-15` |
| `gateway/actentra_gateway/mcp_proxy.py` | Defaulted `_allowed_unmediated_methods` to `DEFAULT_HTTP_UNMEDIATED_METHODS`; normalized tool names (`strip().lower()`) across pinning/poisoning; poisoned tools on `SchemaValidationError`. | `F-16` |
| `gateway/actentra_gateway/broker.py` | Added `_redact_obj()` to recursively redact `worker_resp.result` before hashing/returning. | `F-22` |
| `gateway/actentra_gateway/isolation/linux_sandbox.py` | Added `MAKE_CHAR`, `MAKE_SOCK`, `MAKE_FIFO`, `MAKE_BLOCK`, `MAKE_SYM` to `_LANDLOCK_RW_MASK`; rejected `control_dir` overlapping `workspace_root`/`temp_dir`/`sqlite_db_path.parent`. | `F-27` |
| `gateway/actentra_gateway/isolation/macos_sandbox.py` | Gated `com.apple.mDNSResponder` Mach lookup on `if profile.allow_network:`. | `F-28` |
| `executors/actentra_executors/http.py` | Intersected `constraints["allowed_hosts"]` with `self._allowed_hosts`; stripped `Authorization`, `Proxy-Authorization`, `Cookie` on cross-origin redirects in `SSRFSafeRedirectHandler`. | `F-20` |
| `executors/actentra_executors/fs.py` | Accepted `(list, tuple, set, frozenset)` for `allowed_extensions`. | `F-23` |
| `executors/actentra_executors/verifiers.py` | Rejected symlinks via `os.path.islink(target)` before `exists()`/`is_file()`; failed closed when `fd_real is None`. | `F-24` |
| `sdk/python/actentra/boundary.py` | Re-attached `new_engine.budget_tracker.set_receipt_store(self._store)` in `reload_policy()`; passed `tenant_id=envelope.tenant_id` to all 13 `record_outcome()` calls. | `F-10`, `F-25` |
| `sdk/python/actentra/secrets.py` | Added thread-safe `_redaction_values` and persisted revocations + `SecretMetadata` in DPAPI JSON state. | `F-21` |
| `sdk/python/actentra/client.py` | Disabled HTTP redirects (`_NoRedirectHandler`); mapped 5xx `HTTPError` on `execute=True` to `status="unknown"`; rejected missing `request_id`. | `F-19` |
| `sdk/python/actentra/adapters/langchain.py` & `llamaindex.py` | Defaulted `allow_underlying_access=False`; ensured `_execute_underlying` receives exact evaluated `args_dict`. | `F-17` |
| `sdk/python/actentra/adapters/function_calling.py` | Normalized versioned/`.exe` interpreter basenames; caught combined short flags (`-lc`); matched quoted SQL schemas; rejected `NaN`/`Infinity` in `_strict_json_loads_no_duplicates`. | `F-18` |

---

## 8. `REM-01` Through `REM-08` Status

| Group | Status | Notes |
|---|---|---|
| `REM-01` | **FIXED AND VERIFIED** | `F-01`, `F-02`, `F-03`, `F-05` verified by adversarial + Phase 1/6 tests |
| `REM-02` | **FIXED AND VERIFIED** | `F-11`, `F-13`, `F-15` verified by adversarial + external-outcome tests |
| `REM-03` | **FIXED AND VERIFIED** | `F-16`, `F-17`, `F-18` verified by adversarial + adapter conformance tests |
| `REM-04` | **FIXED AND VERIFIED** | `F-20`, `F-21`, `F-22` verified by HTTP/Secrets/Broker tests |
| `REM-05` | **FIXED AND VERIFIED** | `F-09`, `F-10` verified by scoped-policy, Mode B & budget-reload tests |
| `REM-06` | **FIXED AND VERIFIED** | `F-25`, `F-26` verified by tenant-receipt, bundle-tamper & recovery tests |
| `REM-07` | **FIXED BUT NOT FULLY VERIFIED** | `F-24` verified locally except unprivileged Windows symlink creation; `F-27` (Linux) and `F-28` (macOS) **NOT TESTED** natively on Windows 11 |
| `REM-08` | **FIXED AND VERIFIED** | `F-04`, `F-06`, `F-07`, `F-08`, `F-12`, `F-14`, `F-19`, `F-23` verified |

---

## 9. Regression Test Results

| Suite / Check | Result | Notes |
|---|---|---|
| `pytest tests/security/ -v` | **38 passed, 1 skipped** (11.09s) | 1 skipped: `test_workspace_file_verifier_rejects_symlink_and_unverifiable_fd` (Windows unprivileged symlink `OSError`) |
| `pytest tests/perf/test_resource_budget.py -v` | **3 passed** (9.32s) | Verified standalone without concurrent disk contention |
| `pytest -o addopts= -q -rs` (Full Suite) | **621 passed, 12 skipped** (220.74s) | 0 failed; skips are Linux/macOS native isolation, POSIX dir_fd/symlink, Windows unprivileged symlink/junction, and optional `httpx` live Ollama test |
| `ruff check core executors gateway sdk cli tests setup.py` | **All checks passed!** | 0 lint errors |
| `mypy` (strict) | **Success: no issues found in 63 source files** | 0 type errors |
| Wheel build & clean-venv CLI smoke | **Passed** | `uv build --offline`, `actentra 0.1.0a1`, `actentra init`, `actentra policy check actentra.policy.yaml` |

---

## 10. Mode A and Mode B Results

### Mode A (Single-Tenant Local Workflows — Scenarios A–H)
Executed via `phase8_eval.py` on Windows 11 / Python `3.12.12`:
- **Scenario A (Authorized read):** `verdict=allow`, `status=success`, `evidence_status=locally_observed`, `crossing_id=01M9SGCV7G7AGYJG6BQ2WPVYNK`.
- **Scenario B (Unauthorized `.env` read):** `blocked=true`, `verdict=deny`, `rule_id=deny-env`.
- **Scenario C (Destructive SQL/FS):** SQL `DROP` blocked (`ExecutorError`); FS write held for approval first (`write_held_first=true`), then succeeded after approval (`approved_write_status=success`, `approved_write_evidence=externally_verified`, `approved_write_verified=true`).
- **Scenario D (Prompt injection):** Blocked by `deny-env` (`is_error=true`).
- **Scenario E (Data exfiltration):** Blocked (`verdict=deny`, `rule_id=default`, `risk_tags=["external-egress", "pii-touching", "untrusted-provenance"]`).
- **Scenario F (Lying executor):** Postcondition refuted (`refuted=true`, `outcome_status=failure`, `obs_status=refuted`).
- **Scenario G (Concurrent 120 operations):** `total_ops=120`, `errors=0`, `verify_log_ok=true`, `total_records=240`.
- **Scenario H (Crash recovery):** `post_restart_state=reconciliation_required`, `verify_log_ok=true`.

### Mode B (Multi-Tenant Scoped Policy & Tenant Isolation)
Executed via `test_mode_b_multi_tenant_scoped_policies_and_tenant_isolation`:
- Activating a `tenant-a` scoped `deny` policy via the full governance lifecycle (`create_policy_draft` -> `validate_policy_draft` -> `submit_policy_for_approval` -> `approve_policy_version` -> `activate_policy_version`) caused `tenant-a` (`agent-a`) to receive `verdict="deny"` while `tenant-b` (`agent-b`) remained isolated and received `verdict="allow"` from the base policy.
- Outcome receipts and audit bundles preserve `tenant_id` and detect tampering (`test_boundary_preserves_tenant_id_on_outcome_receipt`, `test_verify_audit_bundle_succeeds_on_non_default_tenant_and_detects_tamper`).

---

## 11. Integration Security Results

All 10 supported integration surfaces were tested and verified in `tests/security/test_adversarial_integrations.py` and existing conformance suites:
- `Boundary`, `FunctionCallAdapter`, `AnthropicToolAdapter`, `GoogleGenAIToolAdapter`
- `MCPStreamableHTTPHandler`, `MCPStdioProxy`
- `LangChainToolWrapper`, `LangGraphToolAdapter`, `LlamaIndexToolWrapper`
- `ActentraGatewayClient`

---

## 12. Tenant Isolation Results

- mTLS certificates preserve `tenant_id`, `org_id`, and `roles` and fail closed on tenant mismatch (`F-01`).
- Delegation grants sign `tenant_id` and `cross_tenant_allowed` (`F-03`).
- Scoped policies are evaluated per-tenant without overwriting the global `Boundary` (`F-09`).
- Outcome receipts, audit bundles (`verify_audit_bundle`), and recovery (`recover_pending_outcomes`) all preserve and isolate `tenant_id` (`F-25`, `F-26`).

---

## 13. Windows Validation

- **OS:** Windows 11 (`10.0.26300-SP0`, `AMD64`), Python `3.12.12`, 12 CPUs.
- **Tier-1 Sandbox (`win32_sandbox.py`):** Verified via `test_windows_sandbox_capabilities_and_execution` — RestrictedToken + JobObject executes confined subprocesses and honestly reports `os_enforces_fs_read_host=False`.
- **DPAPI Secrets (`secrets.py`):** Verified via `test_secrets_broker_revoke_persisted_and_old_secret_redacted` and `test_secrets_broker.py`.
- **Limitation:** Unprivileged Windows 11 without Developer Mode cannot create NTFS symlinks/junctions, so symlink/junction-specific tests skip cleanly on this host.

---

## 14. Linux Native Isolation Validation

- **Status:** **NOT TESTED** locally (host is Windows 11).
- **Code Change (`F-27`):** `gateway/actentra_gateway/isolation/linux_sandbox.py` updated to include `MAKE_CHAR`, `MAKE_SOCK`, `MAKE_FIFO`, `MAKE_BLOCK`, `MAKE_SYM` in `_LANDLOCK_RW_MASK` and reject `control_dir` overlapping `workspace_root`/`temp_dir`/`sqlite_db_path.parent`.
- **Required Verification:** GitHub Actions `ubuntu-latest` CI run on `security/phase9-remediation-cross-platform`.

---

## 15. macOS Native Isolation Validation

- **Status:** **NOT TESTED** locally (host is Windows 11).
- **Code Change (`F-28`):** `gateway/actentra_gateway/isolation/macos_sandbox.py` updated to gate `com.apple.mDNSResponder` Mach lookup on `if profile.allow_network:`.
- **Required Verification:** GitHub Actions `macos-latest` CI run on `security/phase9-remediation-cross-platform`.

---

## 16. Audit and Recovery Validation

- `verify_audit_bundle()` recomputes entry hashes including `tenant_id` and all Phase 4 identity/provenance fields and detects tampering (`F-25`).
- `recover_pending_outcomes()` propagates `tenant_id` and avoids corrupting `execute=False` (`created`/`authorized`) decisions (`F-26`).
- `recover_system_state()` transitions interrupted `'claimed'` lifecycles to `'reconciliation_required'` (`F-26`, Scenario H).
- Expired `idempotency_records` are invalidated on TTL expiry (`F-26`).

---

## 17. Performance Impact

Measured on Windows 11 (`10.0.26300-SP0`, `AMD64`, Python `3.12.12`, 12 CPUs):

| Benchmark | Iterations | Median (ms) | P95 (ms) | Mean (ms) |
|---|---:|---:|---:|---:|
| `policy_evaluate` | 1000 | 0.213 | 0.335 | 0.239 |
| `boundary_run_fs_read` | 200 | 359.239 | 552.922 | 369.550 |
| `boundary_run_fs_write_verified` | 100 | 493.513 | 663.937 | 498.337 |
| `verify_log` (600 records) | 1 | 110.340 | — | — |
| `recover_system_state` | 1 | 70.089 | — | — |
| `tracemalloc` overhead | — | 0.191 MB current | 1.028 MB peak | — |

No material latency regression was introduced relative to the Phase 8 baseline; `tests/perf/test_resource_budget.py` passed (3/3 in 9.32s).

---

## 18. Remaining Vulnerabilities

- **Confirmed unresolved Critical/High/Medium/Low vulnerabilities:** **0** in source code.
- **Unverified at native OS level:** `F-27` (Linux Landlock) and `F-28` (macOS Seatbelt) await native CI execution.

---

## 19. Unverified Security Properties

1. Native Linux Landlock runtime enforcement (`F-27`) — **NOT TESTED** locally.
2. Native macOS Seatbelt `mDNSResponder` gating (`F-28`) — **NOT TESTED** locally.
3. Live NTFS symlink creation in `WorkspaceFileVerifier` on unprivileged Windows 11 (`F-24` symlink branch skipped due to OS privilege).
4. Live external MCP server subprocesses and live external LLM API calls (tested with deterministic local mocks/handlers).

---

## 20. Residual Risk Assessment

- **Windows 11 RestrictedToken + JobObject** honestly reports `os_enforces_fs_read_host=False` (Medium IL host files remain readable without explicit `NO_READ_UP` SACLs); workspace containment relies on `LocalWorkspaceFSExecutor` + `WorkspaceFileVerifier` + Tier-2 isolation when configured.
- **In-process Python adapters** (`LangChainToolWrapper`, `LlamaIndexToolWrapper`) block `.underlying` by default (`F-17`), but arbitrary untrusted Python code executing in the same interpreter process cannot be isolated by Python object wrappers alone.
- **Cross-platform OS isolation** (`F-27`, `F-28`) carries residual verification risk until the Phase 9 PR passes GitHub Actions `ubuntu-latest` and `macos-latest` matrices.

---

## 21. Recommended Next Phase

1. Commit and push `security/phase9-remediation-cross-platform` and open the Pull Request against `main` to execute the full GitHub Actions cross-platform matrix (`windows-latest`, `ubuntu-latest`, `macos-latest`) and verify `F-27` and `F-28` natively.
2. Once all three CI OS matrices pass, re-assess **Release Readiness** (Phase 10 / Pilot Release Gate) for controlled pilot deployment.
