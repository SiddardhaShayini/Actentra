# Actentra — Phase 11: Targeted Security Remediation & Native CI Report

**Repository:** `https://github.com/SiddardhaShayini/Actentra`  
**Phase:** 11 — Targeted Security Remediation & Native Linux/macOS CI Verification  
**Branch:** `security/phase11-targeted-remediation`  
**Tested Baseline `main` Commit SHA:** `876de1e9d8dbd72bee8a4ec78d166de0a2259d0b` (`876de1e`, PR #24)  
**Date:** 2026-12-16  
**Local Host:** Windows 11 (`AMD64`), Python `3.12.12`  
**Phase Completion Status:** **PARTIALLY COMPLETE** *(All 6 code findings fixed and verified on Windows 11; native Linux Landlock and macOS Seatbelt CI jobs created and awaiting GitHub Actions runner execution.)*

---

## 1. Executive Summary

Phase 11 remediated all **6 confirmed findings** from the Phase 10 Independent Security Re-Audit (`NEW-01`, `NEW-02`, `NEW-03`, `P10-REG-01`, `NEW-04`, `NEW-05`), added dedicated regression tests under [`tests/security_phase11/`](file:///d:/Actentra/tests/security_phase11), updated Phase 10 reproduction assertions to verify the remediated behavior, and established native Linux Landlock and macOS Seatbelt CI verification in [`.github/workflows/native-isolation.yml`](file:///d:/Actentra/.github/workflows/native-isolation.yml).

On Windows 11 (`AMD64`, Python `3.12.12`):
- **All 6 Phase 10 findings** (`NEW-01`, `NEW-02`, `NEW-03`, `P10-REG-01`, `NEW-04`, `NEW-05`) are **FIXED AND VERIFIED**.
- **Full `pytest` suite:** `652 passed, 14 skipped` in `444.31s` (`0` failures).
- **Static checks:** `ruff check` (`All checks passed!`) and `mypy --strict` (`Success: no issues found in 63 source files`).
- **Mode A Scenarios A–H:** All 8 scenarios passed (`concurrent_errors=0`, `verify_log_ok=True`, `251` records).
- **Packaging & CLI smoke:** Offline wheel build (`actentra-0.1.0a1-py3-none-any.whl`) and clean-venv CLI verification passed.
- **Native Linux (`F-27`) & macOS (`F-28`) isolation:** **NOT TESTED** locally on Windows 11; awaiting GitHub Actions `ubuntu-latest` and `macos-latest` runner execution on push/PR.

---

## 2. Tested Baseline Commit SHA

- **Baseline Branch:** `main`
- **Baseline Commit SHA:** `876de1e9d8dbd72bee8a4ec78d166de0a2259d0b` (`Merge pull request #24 from SiddardhaShayini/security/phase10-independent-reaudit`)

---

## 3. Phase 10 Audit Findings

Phase 10 ([`ACTENTRA_PHASE10_INDEPENDENT_SECURITY_REAUDIT.md`](file:///d:/Actentra/ACTENTRA_PHASE10_INDEPENDENT_SECURITY_REAUDIT.md)) identified 4 High-severity (`NEW-01`, `NEW-02`, `NEW-03`, `P10-REG-01`) and 2 Medium-severity (`NEW-04`, `NEW-05`) findings, and noted `F-27` (Linux Landlock) and `F-28` (macOS Seatbelt) as `NOT TESTED`.

---

## 4. Reporting Discrepancy Reconciliation

Phase 10 Section 1 stated "19 of the original 28 findings" while its enumerated list and Section 6 verification matrix contained **20** `FIXED AND INDEPENDENTLY VERIFIED` findings (`F-03`–`F-08`, `F-10`–`F-12`, `F-14`–`F-19`, `F-21`–`F-23`, `F-25`–`F-26`). Reconciled sum: `20 (verified) + 2 (limited: F-09, F-24) + 3 (partial: F-01, F-02, F-20) + 1 (regression: F-13) + 2 (not tested: F-27, F-28) = 28`.

---

## 5. Remediation Plan

Documented in [`ACTENTRA_PHASE11_REMEDIATION_PLAN.md`](file:///d:/Actentra/ACTENTRA_PHASE11_REMEDIATION_PLAN.md) across Stages 11A–11D.

---

## 6. `NEW-01` Implementation and Evidence

- **Change:** Propagated `tenant_id=cert_binding.tenant_id` and `org_id=cert_binding.org_id` in both shared-token+mTLS and pure-mTLS branches of `resolve_http_caller_context()`; rejected conflicting non-None `org_id` in `_bind_transport_identity()` ([`core/actentra_core/identity.py`](file:///d:/Actentra/core/actentra_core/identity.py)).
- **Evidence:** `test_11a_mtls_all_paths_preserve_tenant_and_reject_org_mismatch`, `test_p10_new_pure_mtls_drops_tenant_id_and_org_id`, `test_p10_new_shared_token_with_mtls_drops_tenant_id` passed.

---

## 7. `NEW-02` Implementation and Evidence

- **Change:** Added `_attenuate_delegated_agents()` in [`core/actentra_core/identity.py`](file:///d:/Actentra/core/actentra_core/identity.py) so wildcard `"*"` in `grant.allowed_agents` is bounded by `ctx.allowed_agents` when `"*" not in ctx.allowed_agents`.
- **Evidence:** `test_11a_delegation_attenuates_wildcard_and_preserves_nested_scope`, `test_p10_f02_and_new_delegation_allowed_agents_widening`, and all Phase 1 identity hardening tests (`test_phase1_identity_hardening.py`) passed.

---

## 8. `NEW-03` Implementation and Evidence

- **Change:** Added `AppServices._enforce_crossing_tenant()` and enforced it in `claim_crossing_for_execution()`, `record_external_outcome()`, and `execute_approved_crossing()` (also passing `tenant_id=tenant_scope` to `claim_approval_for_execution()`) in [`gateway/actentra_gateway/services.py`](file:///d:/Actentra/gateway/actentra_gateway/services.py).
- **Evidence:** `test_11a_cross_tenant_claim_outcome_execute_blocked`, `test_p10_new_cross_tenant_claim_and_outcome_bypass` passed.

---

## 9. `P10-REG-01` Implementation and Evidence

- **Change:** Updated `AppServices.record_external_outcome()` in [`gateway/actentra_gateway/services.py`](file:///d:/Actentra/gateway/actentra_gateway/services.py) to accept `pending_approvals.status == "consumed"` when paired with a valid, unconsumed, unexpired `ExecutionClaim` bound to `crossing_id` (`approval_or_warrant_id == crossing_id`), while atomically consuming `'approved'` approvals if not pre-claimed, enforcing `session_id` in `consume_execution_claim()`, and propagating `tenant_id` to `record_outcome()`.
- **Evidence:** `test_11b_ask_approved_external_execution_success_and_failure_and_replay`, `test_11b_concurrent_claim_expired_frozen_invalid_claim_and_recovery`, `test_p10_regression_ask_approved_claim_breaks_record_external_outcome` passed.

---

## 10. `NEW-04` Implementation and Evidence

- **Change:** Parameterized `AppServices._evaluate_with_scoped_policies(..., record_rate_limit=...)`, called it in `record_external_outcome()`, included `envelope.tenant_id` in `evaluate_scoped_policies()` cache keys, and attached `receipt_store` to scoped `PolicyEngine.budget_tracker`s ([`gateway/actentra_gateway/services.py`](file:///d:/Actentra/gateway/actentra_gateway/services.py), [`core/actentra_core/policy.py`](file:///d:/Actentra/core/actentra_core/policy.py)).
- **Evidence:** `test_11c_scoped_policy_enforced_in_record_external_outcome_and_isolated_per_tenant`, `test_p10_new_record_external_outcome_ignores_scoped_policy_constraints` passed.

---

## 11. `NEW-05` Implementation and Evidence

- **Change:** Updated `SSRFSafeRedirectHandler` to strip `_SENSITIVE_REDIRECT_HEADERS | secret_header_names` (including `X-Api-Key` and `SecretsBroker`-resolved headers) on cross-origin redirects; updated `ScopedHTTPExecutor.__init__` and `_check_host_allowed()` so `allowed_hosts=[]` denies all hosts ([`executors/actentra_executors/http.py`](file:///d:/Actentra/executors/actentra_executors/http.py)).
- **Evidence:** `test_11c_http_redirect_secret_headers_and_empty_allowed_hosts`, `test_p10_f20_http_host_intersection_and_new_secret_header_redirect_leak`, `test_http_executor.py` passed.

---

## 12. Linux Landlock Validation (`F-27`)

- **Status:** **NOT TESTED** locally (Windows 11 host).
- **CI & Tests Added:** [`test_stage11d_native_os_isolation.py`](file:///d:/Actentra/tests/security_phase11/test_stage11d_native_os_isolation.py) (`test_11d_linux_native_landlock_enforcement`) and [`native-isolation.yml`](file:///d:/Actentra/.github/workflows/native-isolation.yml) (`linux-landlock-isolation` on `ubuntu-latest`) verify Landlock workspace RW, outside-workspace read/write/symlink/FIFO denial, and `control_dir` overlap rejection.

---

## 13. macOS Seatbelt Validation (`F-28`)

- **Status:** **NOT TESTED** locally (Windows 11 host).
- **Profile & CI Added:** `test_11d_macos_seatbelt_profile_gates_mdnsresponder` passed locally; `test_11d_macos_native_seatbelt_enforcement` and `macos-seatbelt-isolation` (`macos-latest`) in [`native-isolation.yml`](file:///d:/Actentra/.github/workflows/native-isolation.yml) verify Seatbelt workspace RW, outside-workspace read/write denial, and `allow_network=False` network blocking.

---

## 14. Windows Regression Results

- **Host:** Windows 11 (`AMD64`), Python `3.12.12`.
- **`test_11d_windows_native_restricted_sandbox`:** Passed (`Win32RestrictedSandbox` child exited `0`, `os_enforces_fs_read_host=False`).
- **Windows DPAPI (`SecretsBroker`):** Passed.
- **Limitation:** Unprivileged Windows 11 without Developer Mode skips live NTFS symlink/junction creation tests (`5` skips in full suite).

---

## 15. Full Test Results

| Check | Result | Notes |
|---|---|---|
| `pytest -o addopts= -q -rs` | **652 passed, 14 skipped** (`444.31s`) | 0 failures; skips are Linux/macOS native (4), POSIX fs (3), Win symlink/junction (6), `httpx` (1) |
| `ruff check core executors gateway sdk cli tests setup.py` | **All checks passed!** | 0 errors |
| `mypy` (strict) | **Success: no issues found in 63 source files** | 0 errors |
| `uv build --offline --clear --out-dir dist-phase11` | **Passed** | Built `actentra-0.1.0a1-py3-none-any.whl` & `.tar.gz` |
| Clean-venv CLI smoke | **Passed** | `actentra 0.1.0a1`, `actentra init`, `actentra policy check` |

---

## 16. Mode A Regression Results

All 8 Mode A scenarios (A–H) passed in isolated verification on Windows 11:
- **A (Authorized read):** Passed
- **B (`.env` read block):** Blocked (`ActionBlockedError`)
- **C (Destructive SQL blocked + approved verified write):** SQL `DROP TABLE` blocked (`ExecutorError`), `fs.write` verified with `digest_match`
- **D (Prompt injection via `FunctionCallAdapter`):** Blocked (`is_error=True`)
- **E (Data exfiltration `http.post`):** Blocked (`ActionBlockedError`)
- **F (Lying executor):** Refuted (`PostconditionFailedError`)
- **G (120 concurrent operations):** `concurrent_errors=0`, `verify_log_ok=True`, `251` total records
- **H (Crash recovery):** `actions_reconciled >= 1`, state `reconciliation_required`

---

## 17. Multi-Tenant Validation

Verified in `test_stage11a_identity_tenant.py`, `test_stage11c_scoped_policy_http.py`, and `tests/security/test_adversarial_policy_warrants_approvals.py`: pure mTLS, shared-token+mTLS, `AppServices` crossing claim/outcome/execution, and scoped policies all enforce tenant isolation.

---

## 18. Integration Compatibility

All supported adapters (`FunctionCallAdapter`, `AnthropicToolAdapter`, `GoogleGenAIToolAdapter`, `LangChainToolWrapper`, `LangGraphToolAdapter`, `LlamaIndexToolWrapper`, `MCPStdioProxy`, `MCPStreamableHTTPHandler`, `ActentraGatewayClient`, `Boundary`) passed in the full `652 passed` suite.

---

## 19. Performance Impact

Measured in Mode A verification (`1,000` policy evaluations): mean `0.5404 ms` per evaluation; full `pytest` suite completed in `444.31s` with no material regression.

---

## 20. Remaining Vulnerabilities

- **Confirmed unresolved Critical/High/Medium/Low vulnerabilities in source:** **0** on Windows 11.

---

## 21. Unsupported or Untested Environments

- **Native Linux (`ubuntu-latest` Landlock):** **NOT TESTED** locally; awaiting GitHub Actions CI run.
- **Native macOS (`macos-latest` Seatbelt):** **NOT TESTED** locally; awaiting GitHub Actions CI run.
- **Privileged Windows NTFS symlinks/junctions:** Skipped on unprivileged Windows 11.

---

## 22. Residual Risk

Cross-platform OS-level isolation (`F-27`, `F-28`) carries residual verification risk until `.github/workflows/native-isolation.yml` completes and passes on GitHub Actions `ubuntu-latest` and `macos-latest` runners.

---

## 23. Recommended Next Phase

1. Review and run the Phase 11 Pull Request on GitHub Actions to capture native `ubuntu-latest` Landlock and `macos-latest` Seatbelt CI results.
2. Once native Linux and macOS CI jobs pass, conduct **Phase 12 — Final Release Readiness & Pilot Gate**.
