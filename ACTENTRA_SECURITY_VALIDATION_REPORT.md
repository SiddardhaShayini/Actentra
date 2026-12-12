# Actentra — Phase 7: Independent Security Validation Report

**Repository:** `https://github.com/SiddardhaShayini/Actentra`  
**Phase:** 7 — Independent Validation  
**Branch:** `security/phase7-independent-validation`  
**Tested Baseline Commit SHA:** `a7d5ca8` (`Merge pull request #20 from SiddardhaShayini/enterprise/phase6-enterprise-architecture` on `origin/main`)  
**Validation Date:** 2026-12-12  
**Final Security Verdict:** **FAILED** (Confirmed High-severity boundary bypasses in identity/tenant binding, delegation attenuation, approval/claim enforcement, MCP/HTTP mediation, and audit bundle verification; Linux/macOS native OS isolation untested)

---

## 1. Executive Summary

An independent, adversarial security validation of Actentra was conducted at commit `a7d5ca8` (the Phase 6 integration target on `origin/main`). The validation combined full-codebase static review, baseline test verification (`583 passed, 11 skipped`), static analysis (`ruff`, `mypy --strict`), and 36 newly authored adversarial, integration-bypass, OS-isolation, and failure-recovery tests under [tests/security/](file:///d:/Actentra/tests/security).

While Actentra's core single-tenant `PolicyEngine` (deny-overrides), `ActionEnvelope` canonicalization, `LocalFSExecutor` Windows handle-locking, `ScopedSQLiteExecutor` `sqlite3.set_authorizer`, and local SQLite WAL hash-chain (`verify_log()`) demonstrated strong deterministic enforcement, the independent audit uncovered **26 confirmed security findings** (15 High, 9 Medium, 2 Low) — with **24 directly reproduced by automated adversarial tests** and 2 additional High/Medium OS-level/TOCTOU findings confirmed by code inspection on untested POSIX platforms (`LinuxNamespaceSandbox`, `MacOSSeatbeltSandbox`) and race windows (`WorkspaceFileVerifier`, `LocalFSExecutor`).

Key systemic gaps include:
- **Identity & Multi-Tenant Binding:** mTLS transport binding (`_bind_transport_identity`) overwrites `tenant_id` to `"default"` and strips RBAC `roles`; `DelegationGrant` Ed25519 signatures omit `tenant_id` and `cross_tenant_allowed`; `resolve_http_caller_context` computes the **union** of `allowed_agents` instead of the intersection and falls back to the untrusted `x-actentra-audience` header; `HUMAN_OPERATOR` with empty `roles=()` is treated as `is_trusted_operator` and `is_approver`.
- **Approval, Claim & Policy Governance:** `evaluate_scoped_policies()` is never called by `AppServices` or `Boundary`; `Boundary.reload_policy()` detaches persistent `budget_tracker` storage; `AppServices.claim_crossing_for_execution()` accepts `approved` crossings without consuming the approval or checking `frozen`; `consume_execution_claim()` accepts `"anonymous_executor"` to bypass executor principal binding and never verifies `session_id`; `record_external_outcome()` swallows exceptions during policy re-evaluation and silently clears `dec_constraints`.
- **Adapter & Executor Boundaries:** `MCPStdioProxy` forwards all non-`tools/call` JSON-RPC methods unmediated in `serve_stdio` and bypasses `tools/list` pinning / `inputSchema` validation via case/whitespace mismatch (`" READ_FILE "`); `LangChainToolWrapper` and `LlamaIndexToolWrapper` expose `.underlying` by default and pass unmerged parameters that diverge from what `Boundary` evaluated; `ScopedHTTPExecutor` lets policy `constraints["allowed_hosts"]` override (rather than intersect) `self._allowed_hosts` and forwards secret headers across HTTP redirects; `ExecutionBroker` never redacts `worker_resp.result`.
- **Audit & Crash Recovery:** `Boundary._execute_internal()` and `recover_pending_outcomes()` drop `tenant_id` on outcome receipts; `verify_audit_bundle()` omits `tenant_id` and Phase 4 identity fields, causing valid multi-tenant/Phase 4 bundles to fail verification; `recover_pending_outcomes()` permanently bricks unexecuted `execute=False` crossings across restarts; `recover_system_state()` leaves `'claimed'` lifecycles stranded; completed `idempotency_records` never expire.

Per Phase 7 rules, **no production code was modified** during this validation. All confirmed findings are documented with reproducible tests for a dedicated remediation phase.

---

## 2. Validation Scope

In-scope components inspected and tested:
- **Core Kernel (`core/actentra_core/`):** `identity.py`, `policy.py`, `canonicalize.py`, `envelope.py`, `warrants.py`, `claims.py`, `receipts.py`, `checkpoints.py`, `lifecycle.py`, `budgets.py`, `risk.py`, `context.py`, `observations.py`, `audit_export.py`.
- **Gateway & Isolation (`gateway/actentra_gateway/`):** `http_service.py`, `services.py`, `mcp_proxy.py`, `broker.py`, `worker.py`, `protocol.py`, `isolation/base.py`, `isolation/win32_sandbox.py`, `isolation/linux_sandbox.py`, `isolation/macos_sandbox.py`.
- **Executors & Verifiers (`executors/actentra_executors/`):** `fs.py`, `http.py`, `sqlite.py`, `verifiers.py`.
- **SDK & Adapters (`sdk/python/actentra/`):** `boundary.py`, `secrets.py`, `client.py`, `adapters/function_calling.py`, `adapters/langchain.py`, `adapters/llamaindex.py`, `adapters/anthropic.py`, `adapters/google_genai.py`.

Out-of-scope:
- Attacks against external networks, live third-party APIs, or real user data.
- Production code modifications or remediation patches.

---

## 3. Tested Commit SHA

- **Target Integration Commit:** `a7d5ca8` (`Merge pull request #20 from SiddardhaShayini/enterprise/phase6-enterprise-architecture`)
- **Phase 6 Tip Commit:** `81c32ab` (`test(phase6): use cross-platform tmp_path resources in Phase 6 unit tests`)

---

## 4. Branch and Environment Information

| Property | Value |
|---|---|
| **Validation Branch** | `security/phase7-independent-validation` (branched from `origin/main` at `a7d5ca8`) |
| **OS / Architecture** | `Windows-11-10.0.26300-SP0` (`AMD64`) |
| **Python Version** | `3.12.12` (`[MSC v.1944 64 bit (AMD64)]`) |
| **Test Runner** | `pytest 9.2.0`, `hypothesis 6.170.15` |
| **Linters / Type Checkers** | `ruff`, `mypy` (`strict = true`, 63 source files) |
| **Unstaged Local File (Untouched)** | `examples/real_agent_demo/actentra_real_agent_demo.ipynb` (pre-existing local diff, excluded from Phase 7 commits) |

---

## 5. Architecture and Security-Boundary Overview

Actentra implements two deployment modes:
1. **Mode A (Embedded SDK):** `Boundary` runs in-process with the AI agent/framework (`FunctionCallAdapter`, `LangChainToolWrapper`, `LlamaIndexToolWrapper`, `AnthropicToolAdapter`, `GoogleGenAIToolAdapter`). It provides deterministic library-level mediation, not OS process isolation.
2. **Mode B (Isolated Gateway):** `ActentraHTTPServer` / `AppServices` / `ExecutionBroker` mediate HTTP/MCP requests and dispatch tool execution into OS-isolated Tier 1 worker processes (`Win32RestrictedSandbox` / `Win32AppContainerSandbox` on Windows; `LinuxNamespaceSandbox` on Linux; `MacOSSeatbeltSandbox` on macOS) with HMAC-authenticated stdin/stdout IPC and SQLite WAL `ReceiptStore` persistence.

---

## 6. Security Invariants Validation Matrix

| Security Area | Documented Guarantee | Primary Modules | Validation Result | Notes |
|---|---|---|---|---|
| **Identity & mTLS** | Transport cert binds principal, tenant, scopes | `identity.py`, `http_service.py` | **FAILED** | F-01 (`tenant_id`/`roles` dropped), F-05 (`roles=()` operator), F-06 (`session_id=None`), F-07 (`system` unauth loopback) |
| **Delegation** | Attenuated scopes/agents, signed, tenant-bound | `identity.py` | **FAILED** | F-02 (`allowed_agents` union), F-03 (signature omits `tenant_id`), F-04 (header `audience`), F-08 (`ttl<=0` infinite) |
| **Policy Enforcement** | Deterministic deny-overrides, scoped, persistent budgets | `policy.py`, `boundary.py`, `services.py` | **FAILED** | F-09 (`evaluate_scoped_policies` unused), F-10 (`reload_policy` drops budgets) |
| **Warrants & Claims** | Single-use, principal/session/hash bound, strict time | `warrants.py`, `claims.py`, `receipts.py` | **FAILED** | F-11 (`anonymous_executor` & missing `session_id`), F-12 (`verify_warrant` time handling) |
| **Approvals & Outcomes** | Quorum/SoD, context-hash bound, postconditions enforced | `services.py`, `receipts.py`, `boundary.py` | **FAILED** | F-13 (`claim_crossing` skips approval/frozen), F-14 (stale quorum votes), F-15 (`record_external_outcome` exception swallow) |
| **Integrations / Adapters** | Fail-closed, no bypasses, schema-validated | `mcp_proxy.py`, `adapters/*`, `client.py` | **FAILED** | F-16 (MCP unmediated & case/ws bypass), F-17 (LangChain/LlamaIndex `.underlying` & param mismatch), F-18 (FunctionCall exec/SQL), F-19 (GatewayClient 502) |
| **Executors & Secrets** | FS/HTTP/SQL confinement, DPAPI/redaction | `fs.py`, `http.py`, `sqlite.py`, `verifiers.py`, `secrets.py`, `broker.py` | **FAILED** | F-20 (HTTP redirect secret leak & host override), F-21 (`SecretsBroker` revoke persistence/redaction), F-22 (`broker.py` unredacted result), F-23 (`fs.py` tuple ext), F-24 (`verifiers.py` TOCTOU) |
| **Audit & Recovery** | Hash-chained receipts, bundle verification, crash recovery | `receipts.py`, `checkpoints.py`, `boundary.py` | **FAILED** | F-25 (`verify_audit_bundle` hash mismatch & dropped `tenant_id`), F-26 (`recover_pending_outcomes` / `claimed` / idempotency expiry) |
| **OS Isolation** | Tier 1 worker confinement | `isolation/win32_sandbox.py`, `linux_sandbox.py`, `macos_sandbox.py` | **PARTIAL / NOT TESTED (POSIX)** | Windows `Win32RestrictedSandbox` executed; Linux/macOS NOT TESTED natively (code review found F-27, F-28) |

---

## 7. Adversarial Testing Results (Classes A–F)

All 36 new adversarial tests in [tests/security/](file:///d:/Actentra/tests/security) executed on Windows 11 (`Python 3.12.12`) and **36 passed** (reproducing confirmed findings and verifying positive controls):

| Test Suite | Tests | Passed | Failed | Skipped | Focus |
|---|---|---|---|---|---|
| [test_adversarial_identity_auth.py](file:///d:/Actentra/tests/security/test_adversarial_identity_auth.py) | 11 | 11 | 0 | 0 | Class A: Identity, mTLS, OIDC, Delegation, Claims |
| [test_adversarial_policy_warrants_approvals.py](file:///d:/Actentra/tests/security/test_adversarial_policy_warrants_approvals.py) | 7 | 7 | 0 | 0 | Classes B & D: Policy, Scoped Policies, Warrants, Approvals |
| [test_adversarial_integrations.py](file:///d:/Actentra/tests/security/test_adversarial_integrations.py) | 7 | 7 | 0 | 0 | Section 5: All 7 Adapters/Clients/MCP Proxy |
| [test_adversarial_executors_isolation_audit.py](file:///d:/Actentra/tests/security/test_adversarial_executors_isolation_audit.py) | 11 | 11 | 0 | 0 | Classes C, E, F, Recovery & Win32 Sandbox |
| **Phase 7 Total** | **36** | **36** | **0** | **0** | |

### Existing Baseline Suite & Static Checks
- **Existing Full Suite (`.\.venv\Scripts\python.exe -m pytest -o addopts= -q -rs`):** `583 passed, 11 skipped` in `330.67s`.
  - 1 skip: `tests/integration/test_live_ollama_adapters.py:30` (`httpx` not installed).
  - 5 skips: Windows symlink/junction privilege unavailable in test environment (`test_fs_executor.py:191,211`, `test_phase3_fs_race_confinement.py:301`, `test_posix_fs_security.py:65` x2).
  - 5 skips: POSIX-only tests on Windows (`test_phase3_isolated_gateway.py:901,1010`, `test_posix_fs_security.py:150,226,267`).
- **Ruff Lint (`.\.venv\Scripts\python.exe -m ruff check core executors gateway sdk cli tests setup.py`):** `All checks passed!` (exit code 0).
- **Mypy Strict (`.\.venv\Scripts\python.exe -m mypy`):** `Success: no issues found in 63 source files` (exit code 0).

---

## 8. Integration Bypass Results

Every supported integration was tested in [test_adversarial_integrations.py](file:///d:/Actentra/tests/security/test_adversarial_integrations.py):
1. **`FunctionCallAdapter`** ([function_calling.py](file:///d:/Actentra/sdk/python/actentra/adapters/function_calling.py)): Baseline `python -c` was blocked, but `python3.11 -c` bypassed `_INTERPRETER_EVAL_FLAGS` and quoted SQL schema `"other_db"."users"` bypassed `_SQL_QUALIFIED_TABLE_RE`.
2. **`LangChainToolWrapper`** ([langchain.py](file:///d:/Actentra/sdk/python/actentra/adapters/langchain.py)): Default `allow_underlying_access=True` exposes `.underlying` for direct unmediated invocation; `invoke({"path": "a.txt"}, path="b.txt")` caused `Boundary` to evaluate `path="b.txt"` while the underlying tool received `{"path": "a.txt"}`.
3. **`LlamaIndexToolWrapper`** ([llamaindex.py](file:///d:/Actentra/sdk/python/actentra/adapters/llamaindex.py)): Default `allow_underlying_access=True` exposes `.underlying`; `call({"path": "a.txt"}, path="b.txt")` caused the same policy-vs-execution parameter divergence.
4. **`AnthropicToolAdapter`** ([anthropic.py](file:///d:/Actentra/sdk/python/actentra/adapters/anthropic.py)): Enforces `input` dict and `ActionBlockedError` propagation, but post-execution `CanonicalizationError` (e.g., `NaN` in tool return) is caught and reported as `"is_error": True` despite side effects already occurring.
5. **`GoogleGenAIToolAdapter`** ([google_genai.py](file:///d:/Actentra/sdk/python/actentra/adapters/google_genai.py)): Correctly fails closed on denied calls (`is_error=True`, `"blocked"` in response).
6. **`MCPStdioProxy`** ([mcp_proxy.py](file:///d:/Actentra/gateway/actentra_gateway/mcp_proxy.py)): `serve_stdio` leaves `allowed_unmediated_methods=None`, forwarding `resources/read` and other non-`tools/call` methods unmediated; `tools/call` with `" READ_FILE "` bypassed `inputSchema` (`additionalProperties: False`) and `_poisoned_tools` due to case/whitespace mismatch against `_inspect_tools_list`.
7. **`ActentraGatewayClient`** ([client.py](file:///d:/Actentra/sdk/python/actentra/client.py)): Non-JSON `502 Bad Gateway` `HTTPError` with `execute=True` was misclassified as `status="blocked", executed=False` instead of `"unknown"`.

---

## 9. OS Isolation Results

- **Windows 11 (`Win32RestrictedSandbox`):** Executed live via `select_tier1_sandbox().spawn(...)` in `test_windows_sandbox_capabilities_and_execution`. Verified `proc.guarantees.os_enforces_fs_read_host is False` (RestrictedToken + Low IL without explicit `NO_READ_UP` SACLs cannot block reads of Medium IL host files), and confirmed `JOB_OBJECT_LIMIT_ACTIVE_PROCESS` (`max_processes=1`) blocks child-process spawning (including venv launcher stubs).
- **Windows Symlinks/Junctions:** Existing symlink/junction creation tests were skipped due to lack of `SeCreateSymbolicLinkPrivilege` in the Windows user environment.
- **Linux (`LinuxNamespaceSandbox`):** **NOT TESTED** at runtime (Windows host). Code review identified High-severity Landlock `handled_access_fs` omissions (`MAKE_SYM`, `MAKE_SOCK`, `MAKE_FIFO`, etc.) and `control_dir` overlap under same-UID Landlock.
- **macOS (`MacOSSeatbeltSandbox`):** **NOT TESTED** at runtime (Windows host). Code review identified High-severity unconditional `(allow mach-lookup (global-name "com.apple.mDNSResponder"))` even when `allow_network=False`.

---

## 10. Cross-Platform Results

| Platform | Architecture | Python | Status | Test Summary |
|---|---|---|---|---|
| **Windows 11 (`10.0.26300-SP0`)** | AMD64 | 3.12.12 | **Tested** | Baseline: `583 passed, 11 skipped`; Phase 7: `36 passed, 0 failed` |
| **Ubuntu / Linux** | — | — | **NOT TESTED** | No Linux runtime available in this environment; 5 POSIX unit tests skipped on Windows |
| **macOS** | — | — | **NOT TESTED** | No macOS runtime available in this environment; 1 macOS Seatbelt test skipped on Windows |

---

## 11. Failure and Recovery Results

Tested in [test_adversarial_executors_isolation_audit.py](file:///d:/Actentra/tests/security/test_adversarial_executors_isolation_audit.py):
- **SQLite Hash Chain (`verify_log()`):** Verified intact for local `Boundary.execute()` runs.
- **Confirmed Recovery Defect 1 (`recover_pending_outcomes()`):** Restarting `Boundary` / `ReceiptStore` permanently writes `status="unknown"` outcomes for unexecuted `execute=False` decisions, bricking valid pending crossings due to `idx_receipts_unique_outcome`.
- **Confirmed Recovery Defect 2 (`recover_system_state()`):** Crossings in `'claimed'` lifecycle state are ignored by `recover_system_state()`, remaining stranded in `'claimed'` after a crash.
- **Confirmed Recovery Defect 3 (`register_idempotency_key()`):** `is_expired` is not checked for `status in ("completed", "failed")`, causing expired completed idempotency records to replay indefinitely.

---

## 12. Independent Security Review Findings & Confirmed Vulnerabilities

| ID | Severity | Title | Component / Location | Reproduced |
|---|---|---|---|---|
| **F-01** | **High** | mTLS `_bind_transport_identity` overwrites `tenant_id` to `"default"` and strips RBAC `roles` | `core/actentra_core/identity.py:2215-2226, 2533-2553` | **Yes** (`test_finding_mtls_overwrites_tenant_id_and_strips_roles`) |
| **F-02** | **High** | `resolve_http_caller_context` unions `allowed_agents` instead of intersecting | `core/actentra_core/identity.py:2757-2759, 2901` | **Yes** (`test_finding_delegation_allowed_agents_union_instead_of_intersection`) |
| **F-03** | **High** | `DelegationGrant` Ed25519 signature omits `tenant_id` and `cross_tenant_allowed` | `core/actentra_core/identity.py:552-585` | **Yes** (`test_finding_delegation_grant_signature_excludes_tenant_id`) |
| **F-04** | **Medium** | `resolve_http_caller_context` falls back to untrusted `x-actentra-audience` header | `core/actentra_core/identity.py:2570` | **Yes** (`test_finding_untrusted_audience_header_fallback`) |
| **F-05** | **High** | `HUMAN_OPERATOR` with empty `roles=()` treated as `is_trusted_operator` & `is_approver` | `core/actentra_core/identity.py:1582-1607, 3016` | **Yes** (`test_finding_human_operator_empty_roles_is_trusted_operator_and_approver`) |
| **F-06** | **Medium** | `CallerContext.validate_lifecycle` skips `expected_session_id` when `session_id=None` | `core/actentra_core/identity.py:1746-1754` | **Yes** (`test_finding_validate_lifecycle_skips_session_check_when_none`) |
| **F-07** | **Medium** | Unauthenticated loopback allows reserved IDs (`system`) with `authenticated=True` | `core/actentra_core/identity.py:2998` | **Yes** (`test_finding_reserved_system_id_allowed_in_unauthenticated_loopback`) |
| **F-08** | **Low** | `DelegationRegistry.register_grant(ttl_seconds<=0)` creates infinite-lived grant | `core/actentra_core/identity.py:763` | **Yes** (`test_finding_register_grant_zero_ttl_creates_non_expiring_grant`) |
| **F-09** | **High** | `evaluate_scoped_policies()` unused in runtime; `activate_policy_version` reloads globally; stateless rate limits | `core/actentra_core/policy.py:623-673`; `gateway/actentra_gateway/services.py:4460` | **Yes** (`test_finding_evaluate_scoped_policies_stateless_rate_limits`) |
| **F-10** | **Medium** | `Boundary.reload_policy()` detaches persistent `ReceiptStore` from `budget_tracker` | `sdk/python/actentra/boundary.py:534-541` | **Yes** (`test_finding_reload_policy_detaches_persistent_budget_store`) |
| **F-11** | **High** | `consume_execution_claim()` `"anonymous_executor"` magic bypass & unchecked `session_id` | `core/actentra_core/receipts.py:4620-4688` | **Yes** (`test_finding_consume_execution_claim_anonymous_executor_and_session_bypass`) |
| **F-12** | **Medium** | `verify_warrant()` suppresses malformed `current_time_iso` & raises `TypeError` on naive ISO | `core/actentra_core/warrants.py:189-198` | **Yes** (`test_finding_verify_warrant_suppresses_malformed_current_time_and_rejects_naive`) |
| **F-13** | **High** | `claim_crossing_for_execution()` accepts `approved` without consuming approval or checking `frozen` | `gateway/actentra_gateway/services.py:2000-2021` | **Yes** (`test_finding_claim_crossing_does_not_consume_approval_or_check_frozen`) |
| **F-14** | **Medium** | `add_pending_approval()` preserves prior `approval_decisions` votes across re-submissions | `core/actentra_core/receipts.py:2088, 2365` | **Yes** (`test_finding_add_pending_approval_preserves_prior_votes_in_quorum`) |
| **F-15** | **High** | `record_external_outcome()` swallows exceptions & clears `dec_constraints` (postcondition/claim bypass) | `gateway/actentra_gateway/services.py:2312-2334` | Code-verified |
| **F-16** | **High** | `MCPStdioProxy` forwards non-`tools/call` unmediated & bypasses pinning/schema on case/whitespace | `gateway/actentra_gateway/mcp_proxy.py:109, 146, 198-220, 322-339` | **Yes** (`test_finding_mcp_proxy_unmediated_methods_and_name_normalization_bypass`) |
| **F-17** | **High** | `LangChainToolWrapper` & `LlamaIndexToolWrapper` expose `.underlying` by default & mismatch `input`/`kwargs` | `sdk/python/actentra/adapters/langchain.py:79, 150-222`; `llamaindex.py:57, 124-143` | **Yes** (`test_finding_langchain_*`, `test_finding_llamaindex_*`) |
| **F-18** | **Medium** | `FunctionCallAdapter` bypassed by `python3.11 -c` & quoted SQL schemas `"other_db"."users"` | `sdk/python/actentra/adapters/function_calling.py:79-102, 166-174, 262` | **Yes** (`test_finding_function_calling_interpreter_eval_and_sql_quoted_bypass`) |
| **F-19** | **Medium** | `ActentraGatewayClient` misclassifies non-JSON `502`/`504` as `blocked` (`executed=False`) when `execute=True` | `sdk/python/actentra/client.py:161-180` | **Yes** (`test_finding_gateway_client_502_misclassified_as_blocked_when_execute_true`) |
| **F-20** | **High** | `ScopedHTTPExecutor` lets `constraints["allowed_hosts"]` override `self._allowed_hosts` & leaks secrets on redirect | `executors/actentra_executors/http.py:390-411, 434-437, 537-562` | **Yes** (`test_finding_http_executor_redirect_leaks_secret_headers_and_constraints_override_hosts`) |
| **F-21** | **High** | `SecretsBroker.revoke_secret()` not persisted to DPAPI file & stops redacting revoked secret | `sdk/python/actentra/secrets.py:255-271, 323-330` | **Yes** (`test_finding_secrets_broker_revoke_not_persisted_and_old_secret_unredacted`) |
| **F-22** | **High** | `ExecutionBroker` never redacts `worker_resp.result` via `SecretsBroker` | `gateway/actentra_gateway/broker.py:644-646, 726, 844` | Code-verified |
| **F-23** | **Low** | `LocalFSExecutor` skips `allowed_extensions` check if constraint is `tuple`/`set` | `executors/actentra_executors/fs.py:221-228` | **Yes** (`test_finding_fs_executor_allowed_extensions_tuple_bypass`) |
| **F-24** | **High** | `WorkspaceFileVerifier` uses unpinned intermediate dirs & dangling symlinks satisfy `absent` | `executors/actentra_executors/verifiers.py:64-160, 198-324` | Code-verified |
| **F-25** | **High** | `Boundary` drops `tenant_id` on outcome receipts; `verify_audit_bundle()` fails on non-default `tenant_id` / Phase 4 fields | `sdk/python/actentra/boundary.py:1479+`; `core/actentra_core/checkpoints.py:936-954` | **Yes** (`test_finding_boundary_drops_tenant_id_on_outcome_receipt`, `test_finding_verify_audit_bundle_*`) |
| **F-26** | **Medium** | `recover_pending_outcomes()` bricks `execute=False`; `recover_system_state()` strands `claimed`; completed idempotency never expires | `core/actentra_core/receipts.py:1867-1901, 5160-5163, 6234-6237` | **Yes** (`test_finding_recover_*`, `test_finding_idempotency_*`) |
| **F-27** | **High** | Linux Landlock omits `MAKE_SYM`/`MAKE_SOCK`/`MAKE_FIFO` and `control_dir` overlaps `workspace_root` | `gateway/actentra_gateway/isolation/linux_sandbox.py:59-71, 376-403` | Code-verified (Linux untested) |
| **F-28** | **High** | macOS Seatbelt unconditionally allows `com.apple.mDNSResponder` when `allow_network=False` | `gateway/actentra_gateway/isolation/macos_sandbox.py:137` | Code-verified (macOS untested) |

---

## 13. Unverified Assumptions & Untested Areas

1. **Linux & macOS Native Execution:** `LinuxNamespaceSandbox`, `MacOSSeatbeltSandbox`, and POSIX `dir_fd` race protections were not executed on native Linux/macOS hosts.
2. **Windows Symlink / Junction Privilege:** `SeCreateSymbolicLinkPrivilege` was unavailable in the test environment (5 existing tests skipped).
3. **Live Network / DNS Rebinding & OIDC JWKS:** No live external network requests or external IdP endpoints were tested.
4. **HTTP Service Nonce & Multi-Worker Concurrency:** `http_service.py` pre-auth nonce DoS (`_validate_nonce_and_timestamp` running before `_check_auth`) was identified by code review.

---

## 14. Existing Security Guarantees Successfully Validated

- Deterministic deny-overrides `PolicyEngine` evaluation and fail-closed invalid YAML policy handling.
- OIDC RS256 strict algorithm check (rejects `alg=none` and `HS256` key-confusion attacks).
- Structured Bearer token spoofing rejection when server authentication is configured.
- Windows path canonicalization rejecting `..`, ADS (`:`), reserved device names (`CON`, `NUL`), UNC, and `\\?\` namespaces.
- `ScopedSQLiteExecutor` blocking `ATTACH`, `PRAGMA`, multi-statement `; DROP TABLE`, and `sqlite_master` via `sqlite3.set_authorizer`.
- `GoogleGenAIToolAdapter` failing closed on denied actions.
- Local SQLite WAL hash-chain integrity (`verify_log()`) and `Win32RestrictedSandbox` Job Object / Low IL process execution.

---

## 15. Remediation Recommendations (Prioritized)

1. **P0 (Identity & Multi-Tenancy):** Preserve `tenant_id`, `org_id`, and `roles` in `MTLSPrincipalRegistry` and `_bind_transport_identity`; intersect `allowed_agents` in delegation; sign `tenant_id` and `cross_tenant_allowed` in `DelegationGrant`; require explicit `roles` for `is_trusted_operator` / `is_approver`; enforce `session_id` when `expected_session_id` is set; remove untrusted `x-actentra-audience` fallback and `"anonymous_executor"` magic bypass.
2. **P0 (Approval, Outcome & Policy Integrity):** Wire `evaluate_scoped_policies()` into `AppServices`/`Boundary` with persistent rate/budget tracking; re-attach `receipt_store` in `Boundary.reload_policy()`; consume approvals and check `frozen` in `claim_crossing_for_execution()`; fail closed instead of swallowing exceptions in `record_external_outcome()`.
3. **P0 (MCP, HTTP & Secrets Boundaries):** Default `MCPStdioProxy` to an explicit unmediated method allowlist and normalize tool names consistently for pinning/schema checks; default `allow_underlying_access=False` in LangChain/LlamaIndex wrappers and pass the exact evaluated `args_dict`; intersect `constraints["allowed_hosts"]` with `self._allowed_hosts` and strip `Authorization`/secret headers on cross-origin redirects in `ScopedHTTPExecutor`; redact `worker_resp.result` in `ExecutionBroker`; persist revocations in `SecretsBroker`.
4. **P1 (Audit, Recovery & OS Isolation):** Propagate `tenant_id` to all `record_outcome()` calls and align `verify_audit_bundle()` with `verify_log()`; fix `recover_pending_outcomes()` for `execute=False` crossings, add `'claimed'` to `recover_system_state()`, and enforce `is_expired` on completed idempotency records; add `MAKE_SYM`/`MAKE_SOCK`/`MAKE_FIFO` to Linux Landlock and gate `mDNSResponder` on `allow_network` in macOS Seatbelt; run full CI on Linux and macOS.

---

## 16. Residual Risk & Final Security Verdict

**Final Security Verdict: `FAILED`**

Actentra's core single-tenant policy and canonicalization primitives are solid, **but confirmed High-severity boundary bypasses exist** across multi-tenant mTLS/delegation binding, claim/approval/outcome enforcement, MCP/HTTP mediation, secrets redaction, and audit bundle verification, and native Linux/macOS OS isolation remains unverified. Remediation of the P0/P1 findings above and cross-platform CI verification on Linux and macOS are required before production or pilot sign-off.
