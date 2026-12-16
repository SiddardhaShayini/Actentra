# Actentra — Phase 10: Independent Security Re-Audit Report

**Repository:** `https://github.com/SiddardhaShayini/Actentra`  
**Phase:** 10 — Independent Security Re-Audit  
**Branch:** `security/phase10-independent-reaudit`  
**Tested `main` Commit SHA:** `eb9025dffc3bccda2fbdc6528dcdb0c8c1ca85ed` (`eb9025d`, `Merge pull request #23 from SiddardhaShayini/security/phase9-remediation-cross-platform`)  
**Audit Date:** 2026-12-16  
**Host Environment:** Windows 11 (`AMD64`), Python `3.12.12`, `pytest 9.2.0`  
**Final Security Verdict:** **C. NOT VALIDATED**

---

## 1. Executive Summary

An independent, adversarial security re-audit of Actentra was conducted at `origin/main` (`eb9025dffc3bccda2fbdc6528dcdb0c8c1ca85ed`), following the merge of Phase 9 (`PR #23`). Per Phase 10 rules, **no production code was modified** and **no existing tests were weakened or removed**.

Independent source inspection and 21 newly authored adversarial tests in [`tests/security_phase10/`](file:///d:/Actentra/tests/security_phase10) (`21 passed`, `ruff check` passed with 0 errors; existing `tests/security/` `39 passed, 1 skipped`) establish that Phase 9 successfully eliminated **19 of the original 28 findings** on Windows 11 (`F-03`, `F-04`, `F-05`, `F-06`, `F-07`, `F-08`, `F-10`, `F-11`, `F-12`, `F-14`, `F-15`, `F-16`, `F-17`, `F-18`, `F-19`, `F-21`, `F-22`, `F-23`, `F-25`, `F-26` — 20 items total including `F-03`–`F-08`, `F-10`–`F-12`, `F-14`–`F-19`, `F-21`–`F-23`, `F-25`–`F-26`), while **6 findings are FIXED WITH LIMITATIONS or PARTIALLY FIXED** (`F-01`, `F-02`, `F-09`, `F-20`, `F-24`), **1 finding introduced a functional/security regression** (`F-13` -> `P10-REG-01`), and **2 findings remain NOT TESTED natively** (`F-27` Linux Landlock, `F-28` macOS Seatbelt).

In addition, the audit uncovered **5 new vulnerabilities** (`NEW-01` through `NEW-05`) and **1 Phase 9 regression** (`P10-REG-01`):
- **High (4):** `NEW-01` (pure mTLS and shared-token+mTLS drop `tenant_id` & `org_id` in [`identity.py`](file:///d:/Actentra/core/actentra_core/identity.py)), `NEW-02` (delegation overwrites `allowed_agents` with `grant.allowed_agents` instead of intersecting, enabling privilege widening), `NEW-03` (`AppServices.claim_crossing_for_execution`, `record_external_outcome`, and `execute_approved_crossing` do not enforce `caller_context.tenant_id == dec_rec.tenant_id`), and `P10-REG-01` (Phase 9 `F-13` transitions `pending_approvals.status` to `'consumed'` on claim, causing `record_external_outcome()` to reject every `ASK`-approved crossing with `not_permitted`).
- **Medium (2):** `NEW-04` (`AppServices.record_external_outcome` evaluates `self.boundary.engine.evaluate()` instead of `_evaluate_with_scoped_policies()`, ignoring tenant-scoped `require_postcondition`/`require_claim` constraints; scoped `PolicyEngine` instances also lack `budget_tracker.set_receipt_store()`), and `NEW-05` (`ScopedHTTPExecutor` cross-origin redirect strips only `Authorization`/`Proxy-Authorization`/`Cookie` and leaks custom secret headers like `X-Api-Key`; `_check_host_allowed` treats empty `constraints["allowed_hosts"] = []` as unconstrained).

Because High-severity multi-tenant, delegation, and approval-outcome vulnerabilities remain unresolved and native Linux/macOS OS isolation was not tested on this Windows 11 host, the independent security verdict is **C. NOT VALIDATED**.

---

## 2. Tested Commit SHA

- **Baseline `main` Commit:** `eb9025dffc3bccda2fbdc6528dcdb0c8c1ca85ed` (`eb9025d`, `Merge pull request #23 from SiddardhaShayini/security/phase9-remediation-cross-platform`)
- **Phase 10 Branch:** `security/phase10-independent-reaudit`

---

## 3. Audit Methodology

1. **Mandatory Repository & Diff Inspection:** Verified `origin/main` (`eb9025d`), reviewed all Phase 7–9 reports ([`ACTENTRA_PHASE9_REMEDIATION_PLAN.md`](file:///d:/Actentra/ACTENTRA_PHASE9_REMEDIATION_PLAN.md), [`ACTENTRA_PHASE9_SECURITY_INVARIANTS.md`](file:///d:/Actentra/ACTENTRA_PHASE9_SECURITY_INVARIANTS.md), [`ACTENTRA_PHASE9_REMEDIATION_REPORT.md`](file:///d:/Actentra/ACTENTRA_PHASE9_REMEDIATION_REPORT.md), [`ACTENTRA_SECURITY_VALIDATION_REPORT.md`](file:///d:/Actentra/ACTENTRA_SECURITY_VALIDATION_REPORT.md), [`ACTENTRA_FULL_SYSTEM_EVALUATION.md`](file:///d:/Actentra/ACTENTRA_FULL_SYSTEM_EVALUATION.md)), inspected all 26 files changed in `0789c20..eb9025d`, and surveyed unaudited paths including [`http_service.py`](file:///d:/Actentra/gateway/actentra_gateway/http_service.py) and [`services.py`](file:///d:/Actentra/gateway/actentra_gateway/services.py).
2. **Pre-Test Checklist:** Documented independent attack scenarios and boundary conditions in [`phase10_test_matrix.md`](file:///d:/Actentra/phase10_test_matrix.md) prior to test execution.
3. **Independent Adversarial Harness:** Authored 21 standalone tests across 4 files in [`tests/security_phase10/`](file:///d:/Actentra/tests/security_phase10) without copying or modifying Phase 9 regression tests.
4. **Native Platform Verification:** Executed Windows 11 native `Win32RestrictedSandbox` (`CreateProcessAsUserW` + JobObject) and Windows DPAPI `SecretsBroker` persistence tests. Marked Linux Landlock and macOS Seatbelt `NOT TESTED` due to host OS constraints.

---

## 4. Independence Limitations

- **AI-Assisted Audit Disclosure:** This Phase 10 audit was performed by an AI coding agent in an automated local workspace, not by an independent external human security firm. An AI-assisted audit does not constitute external security certification.
- **Platform Limitation:** Executed on Windows 11 (`AMD64`, Python `3.12.12`). Native Linux (`Landlock` / `LinuxNamespaceSandbox`) and native macOS (`sandbox-exec` / `MacOSSeatbeltSandbox`) could not be executed on this host.
- **Unprivileged Windows Symlink Limitation:** Standard unprivileged Windows 11 without Developer Mode cannot create NTFS symlinks (`os.symlink` raises `OSError`), so live NTFS symlink/junction TOCTOU tests remain unexecuted locally.

---

## 5. Phase 9 Remediation Review

Phase 9 (`0789c20..eb9025d`) addressed the majority of Phase 7's 28 findings cleanly in single-tenant and adapter-level code, but showed three recurring implementation gaps:
1. **Incomplete multi-path propagation:** `F-01` fixed `_bind_transport_identity()` for `token_principals`, but left pure mTLS and shared-token+mTLS paths in [`identity.py`](file:///d:/Actentra/core/actentra_core/identity.py#L2856-L3025) dropping `tenant_id` and `org_id`. Similarly, `F-09` wired `_evaluate_with_scoped_policies()` into `submit_crossing()`, but missed `record_external_outcome()` in [`services.py`](file:///d:/Actentra/gateway/actentra_gateway/services.py#L2402).
2. **Over-broad replacement instead of intersection:** `F-02` replaced `dict.fromkeys((*ctx.allowed_agents, *grant.allowed_agents))` with `tuple(grant.allowed_agents)` instead of intersecting `ctx.allowed_agents` and `grant.allowed_agents`, allowing a wider grant to escalate a restricted token.
3. **State-machine coupling break:** `F-13` transitioned `pending_approvals.status` to `'consumed'` in `claim_crossing_for_execution()`, without updating `record_external_outcome()`'s `p.status != "approved"` check.

---

## 6. Original 28-Finding Verification Matrix

| ID | Orig Sev | Component | Phase 9 Remediation | Independent Attack / Verification | Actual Result | Evidence | Status |
|---|---|---|---|---|---|---|---|
| `F-01` | High | `identity.py` | Preserved `tenant_id`/`org_id`/`roles` in `_bind_transport_identity`; added tenant mismatch check | Tested mTLS+Bearer (pass) AND pure mTLS / shared-token+mTLS (fail) | mTLS+Bearer works; pure mTLS & shared-token+mTLS drop `tenant_id` to `"default"` | `test_p10_f01_*`, `test_p10_new_pure_mtls_*` | **PARTIALLY FIXED** |
| `F-02` | High | `identity.py` | Set `new_allowed = tuple(grant.allowed_agents)` | Restricted token `("agent-a",)` + wide grant `("*",)` | Widens `ctx.allowed_agents` to `("*",)` | `test_p10_f02_and_new_delegation_allowed_agents_widening` | **PARTIALLY FIXED** |
| `F-03` | High | `identity.py` | Signed `tenant_id` & `cross_tenant_allowed` in `DelegationGrant`; enforced `expected_tenant_id` | Tampered `tenant_id` & `cross_tenant_allowed`; presented cross-tenant | Signature verification fails; cross-tenant rejected | `test_p10_f03_delegation_grant_tampering_and_cross_tenant` | **FIXED AND INDEPENDENTLY VERIFIED** |
| `F-04` | Medium | `identity.py` | Removed `or header_audience` fallback | Inspected `resolve_http_caller_context` + boundary conditions | `expected_token_audience` comes only from config | `identity.py:2500`, `test_adversarial_identity_auth.py` | **FIXED AND INDEPENDENTLY VERIFIED** |
| `F-05` | High | `identity.py` | Required explicit operator role for `HUMAN_OPERATOR` | Tested `HUMAN_OPERATOR` with `roles=()` and `scopes=("crossings:read",)` | `is_trusted_operator=False`, `is_approver=False` | `test_p10_f04_f05_f06_f07_f08_boundary_conditions` | **FIXED AND INDEPENDENTLY VERIFIED** |
| `F-06` | Medium | `identity.py` | Removed `self.session_id is not None` guard in `validate_lifecycle` | Called `validate_lifecycle(expected_session_id="sess-123")` with `session_id=None` | Raises `IdentitySecurityError` | `test_p10_f04_f05_f06_f07_f08_boundary_conditions` | **FIXED AND INDEPENDENTLY VERIFIED** |
| `F-07` | Medium | `identity.py` | Blocked `_RESERVED_SYSTEM_IDENTIFIERS` in unauth loopback | Sent `x-actentra-identity: " SYSTEM "` on `127.0.0.1` | Raises `IdentitySecurityError` | `test_p10_f04_f05_f06_f07_f08_boundary_conditions` | **FIXED AND INDEPENDENTLY VERIFIED** |
| `F-08` | Low | `identity.py` | Rejected `ttl_seconds <= 0` in `register_grant` | Passed `ttl_seconds=0` and `-10` | Raises `IdentitySecurityError` | `test_p10_f04_f05_f06_f07_f08_boundary_conditions` | **FIXED AND INDEPENDENTLY VERIFIED** |
| `F-09` | High | `policy.py`, `services.py` | Wired `_evaluate_with_scoped_policies` & `_scoped_engines` cache | Tested `record_external_outcome` with tenant-scoped `require_postcondition` | `submit_crossing` enforces scoped policy; `record_external_outcome` ignores it | `test_p10_new_record_external_outcome_ignores_scoped_policy_constraints` | **FIXED WITH LIMITATIONS** |
| `F-10` | High | `boundary.py` | Re-attached `receipt_store` to `new_engine.budget_tracker` | Called `reload_policy()` and inspected `_receipt_store` | `_receipt_store is b.receipt_store` preserved | `test_p10_f10_reload_policy_preserves_budget_store` | **FIXED AND INDEPENDENTLY VERIFIED** |
| `F-11` | Critical | `receipts.py`, `services.py` | Removed `"anonymous_executor"` bypass; added `session_id` check | Attempted consumption with `"anonymous_executor"` and wrong `session_id` | Raises `ExecutionClaimError`; single-use enforced | `test_p10_f11_f12_f14_claims_warrants_quorum` | **FIXED AND INDEPENDENTLY VERIFIED** |
| `F-12` | Medium | `warrants.py` | Failed closed on malformed/naive timestamps | Passed `"not-a-timestamp"` and naive ISO string | Both return `(False, ...)` | `test_p10_f11_f12_f14_claims_warrants_quorum` | **FIXED AND INDEPENDENTLY VERIFIED** |
| `F-13` | High | `services.py` | Added `frozen` check & `claim_approval_for_execution()` | Concurrent claims (1/5 succeeded), then called `record_external_outcome()` | Concurrent replay blocked, **but** `record_external_outcome` fails with `not_permitted` | `test_p10_f13_*`, `test_p10_regression_ask_approved_*` | **REGRESSION INTRODUCED** |
| `F-14` | Medium | `receipts.py` | Cleared `approval_decisions` in `add_pending_approval()` | Inspected `receipts.py:2092-2095` | Prior votes deleted on re-proposal | `receipts.py:2092-2095` | **FIXED AND INDEPENDENTLY VERIFIED** |
| `F-15` | High | `services.py` | Failed closed on constraint evaluation exception | Inspected `services.py:2404-2408` + `tests/security/` | Returns `policy_evaluation_failed`, never `"success"` | `services.py:2404-2408`, `tests/security/` | **FIXED AND INDEPENDENTLY VERIFIED** |
| `F-16` | High | `mcp_proxy.py` | Restricted `allowed_unmediated_methods`; normalized tool names; poisoned bad schemas | Tested `resources/read`, `prompts/get`, `" tools/call "`, `" READ_FILE "`, `" BAD_SCHEMA_TOOL "` | All blocked fail-closed; HTTP session hijacking returns 403 | `test_p10_f16_mcp_stdio_and_streamable_http_bypass_resistance` | **FIXED AND INDEPENDENTLY VERIFIED** |
| `F-17` | High | `langchain.py`, `llamaindex.py` | Defaulted `allow_underlying_access=False`; passed `args_dict` | Accessed `.underlying` (LC/LG/LI) & invoked with conflicting `dict` + `kwargs` | `.underlying` raises `PermissionError`; `kwargs` override evaluated & blocked | `test_p10_f17_langchain_langgraph_llamaindex_boundaries` | **FIXED AND INDEPENDENTLY VERIFIED** |
| `F-18` | High | `function_calling.py` | Normalized versioned/`.exe` bins, combined flags, quoted SQL, `NaN` | Tested `python3.12 -c`, `python.exe -c`, `bash -lc`, `"other_db"."users"`, `NaN` | All rejected with `is_error=True` before execution | `test_p10_f18_function_calling_and_anthropic_google_adapters` | **FIXED AND INDEPENDENTLY VERIFIED** |
| `F-19` | Medium | `client.py` | Added `_NoRedirectHandler`, 5xx->`unknown`, required `request_id` | Mocked missing `request_id` and 503 with `execute=True` | Missing `request_id` raises `GatewayClientError`; 503 maps to `unknown` | `test_p10_f19_gateway_client_redirects_5xx_and_request_id` | **FIXED AND INDEPENDENTLY VERIFIED** |
| `F-20` | High | `http.py` | Intersected `allowed_hosts`; stripped `Authorization`/`Proxy-Authorization`/`Cookie` | Tested host override, empty `allowed_hosts=[]`, and `X-Api-Key` redirect | Host override blocked; empty `[]` ignored & `X-Api-Key` leaked on 302 | `test_p10_f20_http_host_intersection_and_new_secret_header_redirect_leak` | **PARTIALLY FIXED** |
| `F-21` | High | `secrets.py` | Persisted metadata/revocation to DPAPI; added `_redaction_values` | Registered, revoked, redacted, reloaded DPAPI file on Windows 11 | Revocation persists across reload; in-memory `redact()` scrubs revoked secret | `test_p10_f21_secrets_broker_dpapi_revocation_and_redaction` | **FIXED AND INDEPENDENTLY VERIFIED** |
| `F-22` | High | `broker.py` | Added recursive `_redact_obj()` on `worker_resp.result` | Inspected `broker.py:638-657` + `tests/security/` | Recursively redacts strings/dicts/lists/tuples before hash/return | `broker.py:638-657` | **FIXED AND INDEPENDENTLY VERIFIED** |
| `F-23` | Low | `fs.py` | Accepted `(list, tuple, set, frozenset)` for `allowed_extensions` | Passed `allowed_extensions=(".txt", ".md")` for `.exe` write | Raises `ExecutorError` | `test_p10_f23_f24_fs_extensions_and_verifier_fail_closed` | **FIXED AND INDEPENDENTLY VERIFIED** |
| `F-24` | High | `verifiers.py` | Checked `os.path.islink()` first; failed closed on `fd_real is None` | Monkeypatched `_get_fd_real_path` to `None` | Returns `obs.status == "error"` fail-closed (NTFS symlink skipped on unpriv Win11) | `test_p10_f23_f24_fs_extensions_and_verifier_fail_closed` | **FIXED WITH LIMITATIONS** |
| `F-25` | High | `boundary.py`, `checkpoints.py` | Passed `tenant_id` on outcomes; updated `verify_audit_bundle` hash schema | Executed under `tenant-omega`, exported bundle, tampered `tenant_id` | Valid bundle passes (`ok=True`); tampered `tenant_id` fails (`ok=False`) | `test_p10_f25_f26_audit_bundle_and_recovery` | **FIXED AND INDEPENDENTLY VERIFIED** |
| `F-26` | High | `receipts.py` | Skipped `created`/`authorized` in `recover_pending_outcomes`; added `'claimed'`; checked `is_expired` | Tested `execute=False` survival, `'claimed'` -> `'reconciliation_required'`, expired idempotency | All 3 recovery/idempotency invariants held | `test_p10_f25_f26_audit_bundle_and_recovery` | **FIXED AND INDEPENDENTLY VERIFIED** |
| `F-27` | High | `linux_sandbox.py` | Added special-file Landlock masks; checked `control_dir` overlap | Static inspection only (Windows 11 host) | Code present; `extra_rw_paths` overlap not checked; **NOT TESTED** natively | `linux_sandbox.py:66-76,381-400` | **NOT TESTED** |
| `F-28` | Medium | `macos_sandbox.py` | Gated `com.apple.mDNSResponder` on `profile.allow_network` | Static inspection only (Windows 11 host) | Code present; **NOT TESTED** natively | `macos_sandbox.py:144-146` | **NOT TESTED** |

---

## 7. Identity and Delegation Results (Re-Audit A)

- **mTLS + `token_principals`:** Preserves `tenant_id`, `org_id`, and `roles`, and rejects conflicting non-default `tenant_id` (`F-01`). However, `org_id` mismatch is not rejected (`org_id=cert_binding.org_id or ctx.org_id` at [`identity.py:2581`](file:///d:/Actentra/core/actentra_core/identity.py#L2581)).
- **Pure mTLS & Shared Token + mTLS (`NEW-01`):** Both paths in [`identity.py:2856-2865`](file:///d:/Actentra/core/actentra_core/identity.py#L2856-L2865) and [`identity.py:3016-3025`](file:///d:/Actentra/core/actentra_core/identity.py#L3016-L3025) omit `tenant_id=cert_binding.tenant_id` and `org_id=cert_binding.org_id`, silently downgrading non-default mTLS tenants to `"default"`.
- **Delegation `allowed_agents` (`NEW-02`):** [`identity.py:2761,2815`](file:///d:/Actentra/core/actentra_core/identity.py#L2761) assigns `new_allowed = tuple(grant.allowed_agents)` without intersecting with `ctx.allowed_agents`. A restricted token (`allowed_agents=("agent-a",)`) presenting a wildcard grant (`allowed_agents=("*",)`) escalates to `allowed_agents=("*",)`.
- **Delegation Signatures, RBAC, Lifecycle, Loopback:** `F-03`, `F-04`, `F-05`, `F-06`, `F-07`, `F-08` all passed independent boundary testing.

---

## 8. Claims and Approval Results (Re-Audit B)

- **Execution Claims (`F-11`):** `"anonymous_executor"` bypass is eliminated; `session_id` and `executor_principal_id` are strictly enforced; replay fails.
- **Warrants (`F-12`):** Malformed or timezone-naive `current_time_iso` fails closed.
- **Concurrent Approval Consumption (`F-13`) & Regression (`P10-REG-01`):** 5 concurrent threads calling `claim_crossing_for_execution()` resulted in exactly 1 claim and 4 rejections. However, because `claim_approval_for_execution()` sets `pending_approvals.status = 'consumed'`, subsequent `record_external_outcome()` fails at [`services.py:2369`](file:///d:/Actentra/gateway/actentra_gateway/services.py#L2369) (`if p is None or p.status != "approved":`), breaking external execution reporting for all `ASK`-approved crossings.
- **Cross-Tenant Crossing Claim/Outcome (`NEW-03`):** `AppServices.claim_crossing_for_execution()`, `record_external_outcome()`, and `execute_approved_crossing()` do not call `_resolve_tenant_scope()` or check `caller_context.tenant_id == dec_rec.tenant_id`, allowing `tenant-b` to claim `tenant-a`'s crossings.

---

## 9. Integration Bypass Results (Re-Audit C)

All supported integrations were independently tested in [`test_p10_integrations.py`](file:///d:/Actentra/tests/security_phase10/test_p10_integrations.py):
- **`MCPStdioProxy` & `MCPStreamableHTTPHandler`:** Unmediated methods (`resources/read`, `prompts/get`, `sampling/createMessage`, `" tools/call "`) are blocked; `" READ_FILE "` cannot bypass pinned `inputSchema`; invalid schemas poison the tool; HTTP session hijacking across principals returns `403`.
- **`LangChainToolWrapper`, `LangGraphToolAdapter`, `LlamaIndexToolWrapper`:** `.underlying` raises `PermissionError` by default across all three; conflicting `input` dict + `kwargs` passes the merged/evaluated parameters to `_execute_underlying` and is blocked by policy.
- **`FunctionCallAdapter`, `AnthropicToolAdapter`, `GoogleGenAIToolAdapter`:** Versioned interpreters (`python3.12 -c`), `.exe` (`python.exe -c`), combined flags (`bash -lc`), quoted SQL schemas (`"other_db"."users"`), and `NaN` JSON are rejected; `.env` access is denied across all three adapters.
- **`ActentraGatewayClient`:** Missing `request_id` raises `GatewayClientError`; `503` with `execute=True` maps to `status="unknown", executed=False`.

---

## 10. HTTP and Broker Security Results (Re-Audit D)

- **`ScopedHTTPExecutor`:** Policy `constraints["allowed_hosts"]` cannot widen `self._allowed_hosts`. However, two gaps remain (`NEW-05`): (1) `constraints["allowed_hosts"] = []` is falsy and silently ignored at [`http.py:476`](file:///d:/Actentra/executors/actentra_executors/http.py#L476); (2) `SSRFSafeRedirectHandler.redirect_request()` strips `Authorization`, `Proxy-Authorization`, and `Cookie` on cross-origin redirects, but forwards custom secret headers such as `X-Api-Key`.
- **`SecretsBroker`:** Windows DPAPI persistence of `revoke_secret()` and in-memory redaction of revoked secrets verified (`F-21`).
- **`ExecutionBroker`:** `_redact_obj()` recursively scrubs `worker_resp.result` strings/dicts/lists/tuples before hashing and returning (`F-22`).

---

## 11. Policy Enforcement Results (Re-Audit E)

- **`Boundary.reload_policy()`:** Preserves `budget_tracker._receipt_store` (`F-10`).
- **Scoped Policies (`F-09` / `NEW-04`):** `AppServices.submit_crossing()` evaluates `_evaluate_with_scoped_policies()` without overwriting `self.boundary` for non-default tenants. However:
  1. `AppServices.record_external_outcome()` evaluates `self.boundary.engine.evaluate(env)` instead of `_evaluate_with_scoped_policies(env)`, bypassing tenant-scoped `require_postcondition`/`require_claim` constraints (`NEW-04`).
  2. `evaluate_scoped_policies()` instantiates `PolicyEngine(binding.pack)` in `_scoped_engines` without calling `set_receipt_store(self.boundary.receipt_store)` and keys its cache without `tenant_id` for `organization`/`agent` scopes.

---

## 12. Audit and Recovery Results (Re-Audit F)

- **Multi-Tenant Audit Bundle (`F-25`):** `Boundary.run()` under `tenant-omega` propagates `tenant_id` to outcome receipts; `verify_audit_bundle()` verifies valid bundles (`ok=True`) and rejects `tenant_id` tampering (`ok=False`). *(Note: `verify_audit_bundle({})` with missing `"receipts"` key returns `ok=True, receipts_verified=0`.)*
- **Crash Recovery & Idempotency (`F-26`):** `recover_pending_outcomes()` preserves `execute=False` (`authorized`) crossings; `recover_system_state()` transitions `'claimed'` lifecycles to `'reconciliation_required'`; expired completed `idempotency_records` are purged on re-registration.

---

## 13. Windows Isolation Results (Re-Audit G)

- **Environment:** Windows 11 (`AMD64`), Python `3.12.12`.
- **Native Enforcement:** `Win32RestrictedSandbox` successfully spawned and waited on a RestrictedToken + JobObject child process (`C:\Windows\System32\cmd.exe /c echo win32-sandbox-ok`, exit code `0`).
- **Unsupported / Limitation:** `Win32RestrictedSandbox` does not enforce host filesystem read isolation (`os_enforces_fs_read_host=False`); live NTFS symlink/junction creation is unprivileged-skipped on this host (`F-24`), and `os.path.islink()` in `WorkspaceFileVerifier` does not detect Windows directory junctions (`os.path.isjunction()`).

---

## 14. Linux Isolation Results (Re-Audit G)

- **Status:** **NOT TESTED** natively (audit host is Windows 11).
- **Static Inspection (`F-27`):** `linux_sandbox.py` adds `MAKE_CHAR`, `MAKE_SOCK`, `MAKE_FIFO`, `MAKE_BLOCK`, `MAKE_SYM` to `_LANDLOCK_RW_MASK` and rejects `control_dir` overlapping `workspace_root`, `temp_dir`, or `sqlite_db_path.parent` (though `extra_rw_paths`/`extra_ro_paths` overlap is not checked).

---

## 15. macOS Isolation Results (Re-Audit G)

- **Status:** **NOT TESTED** natively (audit host is Windows 11).
- **Static Inspection (`F-28`):** `macos_sandbox.py` gates `(allow mach-lookup (global-name "com.apple.mDNSResponder"))` on `if profile.allow_network:`.

---

## 16. Failure and Concurrency Results (Re-Audit H)

- **Concurrent Approval Claim:** 5-thread race on `claim_crossing_for_execution()` yielded 1 success and 4 rejections (`F-13`).
- **Verifier Fail-Closed:** `WorkspaceFileVerifier` with `_get_fd_real_path` returning `None` failed closed with `status="error"` (`F-24`).
- **Recovery:** `'claimed'` -> `'reconciliation_required'` and `execute=False` preservation verified (`F-26`).

---

## 17. Newly Discovered Vulnerabilities & Regressions

### `P10-REG-01` — `claim_crossing_for_execution` Consuming Approval Breaks `record_external_outcome`
- **Severity:** High (Regression from Phase 9 `F-13`)
- **Affected Component:** [`gateway/actentra_gateway/services.py`](file:///d:/Actentra/gateway/actentra_gateway/services.py#L2129-L2376)
- **Preconditions:** Crossing requires `ASK` approval (`verdict="ask"`), is approved, and is claimed via `claim_crossing_for_execution()`.
- **Attack / Failure Scenario:** `claim_crossing_for_execution()` calls `claim_approval_for_execution()`, setting `pending_approvals.status = 'consumed'`. When the legitimate executor calls `record_external_outcome()`, line 2369 checks `if p is None or p.status != "approved":` and rejects the outcome with `code="not_permitted"`.
- **Reproduction:** `pytest tests/security_phase10/test_p10_claims_approvals_policy.py -k test_p10_regression_ask_approved_claim_breaks_record_external_outcome`
- **Expected Secure Behavior:** `record_external_outcome()` should permit outcome recording when `p.status == "consumed"` AND a valid unconsumed `ExecutionClaim` bound to that approval (`claim_rec.approval_or_warrant_id == crossing_id`) is presented.
- **Recommended Remediation:** Allow `p.status in ("approved", "consumed")` in `record_external_outcome()` only when paired with a valid, matching `ExecutionClaim`.

### `NEW-01` — Pure mTLS and Shared-Token+mTLS Drop `tenant_id` and `org_id`
- **Severity:** High
- **Affected Component:** [`core/actentra_core/identity.py`](file:///d:/Actentra/core/actentra_core/identity.py#L2856-L3025)
- **Preconditions:** Gateway configured with `MTLSPrincipalRegistry` binding having non-default `tenant_id` (and `org_id`), authenticating via pure mTLS or shared `expected_token` + mTLS.
- **Attack Scenario:** Caller authenticates with a valid `tenant-isolated` mTLS certificate; `resolve_http_caller_context()` constructs `CallerContext` without `tenant_id=cert_binding.tenant_id` or `org_id=cert_binding.org_id`, silently assigning `tenant_id="default"`.
- **Reproduction:** `test_p10_new_pure_mtls_drops_tenant_id_and_org_id`, `test_p10_new_shared_token_with_mtls_drops_tenant_id`
- **Expected Secure Behavior:** Propagate `tenant_id=cert_binding.tenant_id` and `org_id=cert_binding.org_id` in both branches, and reject `org_id` mismatches in `_bind_transport_identity()`.

### `NEW-02` — Delegation Widens Restricted `allowed_agents` Instead of Intersecting
- **Severity:** High
- **Affected Component:** [`core/actentra_core/identity.py`](file:///d:/Actentra/core/actentra_core/identity.py#L2761-L2815)
- **Preconditions:** Authenticated caller has restricted `allowed_agents=("agent-a",)` and presents a `DelegationGrant` with `allowed_agents=("*",)` (or broader agents).
- **Attack Scenario:** `resolve_http_caller_context()` sets `new_allowed = tuple(grant.allowed_agents)`, widening `ctx.allowed_agents` from `("agent-a",)` to `("*",)`.
- **Reproduction:** `test_p10_f02_and_new_delegation_allowed_agents_widening`
- **Expected Secure Behavior:** Compute the intersection of `ctx.allowed_agents` and `grant.allowed_agents` (treating `"*"` as identity element of intersection).

### `NEW-03` — Cross-Tenant Crossing Claim, Execution & Outcome Bypass in `AppServices`
- **Severity:** High
- **Affected Component:** [`gateway/actentra_gateway/services.py`](file:///d:/Actentra/gateway/actentra_gateway/services.py#L2055-L2480) (`claim_crossing_for_execution`, `record_external_outcome`, `execute_approved_crossing`)
- **Preconditions:** Multi-tenant gateway where `tenant-b` knows or guesses a `crossing_id` belonging to `tenant-a`.
- **Attack Scenario:** `tenant-b` calls `claim_crossing_for_execution(cid, caller_context=tenant_b_ctx)` and receives a valid `claim_id` for `tenant-a`'s crossing because `_resolve_tenant_scope()` is never checked.
- **Reproduction:** `test_p10_new_cross_tenant_claim_and_outcome_bypass`
- **Expected Secure Behavior:** Enforce `caller_context.tenant_id == dec_rec.tenant_id` (unless platform admin where explicitly permitted) in all three methods.

### `NEW-04` — `record_external_outcome()` Ignores Scoped Policy Constraints
- **Severity:** Medium
- **Affected Component:** [`gateway/actentra_gateway/services.py`](file:///d:/Actentra/gateway/actentra_gateway/services.py#L2402)
- **Preconditions:** Active tenant/agent scoped policy adds `require_postcondition: true` or `require_claim: true` while base policy does not.
- **Attack Scenario:** `record_external_outcome()` calls `self.boundary.engine.evaluate(env)` instead of `self._evaluate_with_scoped_policies(env)`, allowing `status="success"` without an observation.
- **Reproduction:** `test_p10_new_record_external_outcome_ignores_scoped_policy_constraints`
- **Expected Secure Behavior:** Call `self._evaluate_with_scoped_policies(env)` (with `record_rate_limit=False` support) and attach `receipt_store` to scoped `PolicyEngine.budget_tracker`.

### `NEW-05` — `ScopedHTTPExecutor` Custom Secret Header Redirect Leak & Empty `allowed_hosts=[]` Bypass
- **Severity:** Medium
- **Affected Component:** [`executors/actentra_executors/http.py`](file:///d:/Actentra/executors/actentra_executors/http.py#L425-L476)
- **Preconditions:** Request includes a custom secret header (e.g. `X-Api-Key`) and receives a 302 redirect to a different origin, or policy sets `constraints={"allowed_hosts": []}`.
- **Attack Scenario:** `SSRFSafeRedirectHandler.redirect_request()` strips only `Authorization`, `Proxy-Authorization`, and `Cookie`, forwarding `X-Api-Key` to `attacker.example`. `_check_host_allowed()` treats `[]` as falsy and skips the constraint check.
- **Reproduction:** `test_p10_f20_http_host_intersection_and_new_secret_header_redirect_leak`
- **Expected Secure Behavior:** Strip all `SecretsBroker`-injected / sensitive auth headers (`x-api-key`, `x-auth-token`, etc.) on cross-origin redirects; treat `constraint_rules is not None` (including `[]`) as an explicit empty allowlist (deny all).

---

## 18. Remaining Security Limitations

1. **Windows Tier-1 Sandbox:** `Win32RestrictedSandbox` cannot enforce host filesystem read isolation (`os_enforces_fs_read_host=False`).
2. **NTFS Junctions:** `WorkspaceFileVerifier` uses `os.path.islink()`, which does not detect Windows NTFS directory junctions (`os.path.isjunction()`).
3. **In-Process Python Adapters:** Arbitrary untrusted Python code in the same interpreter can still access private attributes (`__dict__`).
4. **Linux & macOS Native Isolation:** Unverified at runtime on this Windows 11 host.

---

## 19. Evidence and Reproduction References

- Independent Audit Checklist: [`phase10_test_matrix.md`](file:///d:/Actentra/phase10_test_matrix.md)
- Phase 10 Adversarial Test Suite (`21 passed` in `9.91s`, `ruff check` `All checks passed!`):
  - [`tests/security_phase10/test_p10_identity_auth_delegation.py`](file:///d:/Actentra/tests/security_phase10/test_p10_identity_auth_delegation.py)
  - [`tests/security_phase10/test_p10_claims_approvals_policy.py`](file:///d:/Actentra/tests/security_phase10/test_p10_claims_approvals_policy.py)
  - [`tests/security_phase10/test_p10_integrations.py`](file:///d:/Actentra/tests/security_phase10/test_p10_integrations.py)
  - [`tests/security_phase10/test_p10_http_brokers_audit_os.py`](file:///d:/Actentra/tests/security_phase10/test_p10_http_brokers_audit_os.py)
- Existing Security Regression Suite: `pytest tests/security/ -v` -> `39 passed, 1 skipped` in `12.85s`.

---

## 20. Final Security Verdict

**Verdict: C. NOT VALIDATED**

While Phase 9 remediated the majority of single-tenant, adapter, broker, and audit-bundle findings, **4 High-severity** (`NEW-01`, `NEW-02`, `NEW-03`, `P10-REG-01`) and **2 Medium-severity** (`NEW-04`, `NEW-05`) vulnerabilities remain unresolved in `main` (`eb9025d`), and native Linux/macOS OS isolation (`F-27`, `F-28`) remains `NOT TESTED`. A targeted **Phase 11** remediation pass is required before pilot release.
