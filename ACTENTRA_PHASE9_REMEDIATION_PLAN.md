# Actentra — Phase 9: Security Remediation & Cross-Platform Hardening Plan

**Baseline `main` Commit:** `0789c201808ffe6ccb34f0b440291f7ef728a3e3` (`0789c20`, PR #22)  
**Branch:** `security/phase9-remediation-cross-platform`  
**Primary References:** [ACTENTRA_SECURITY_VALIDATION_REPORT.md](ACTENTRA_SECURITY_VALIDATION_REPORT.md), [ACTENTRA_FULL_SYSTEM_EVALUATION.md](ACTENTRA_FULL_SYSTEM_EVALUATION.md)  

---

## 1. Stage-to-Finding Mapping

| Stage | Remediation Group | Phase 7 Findings Covered | Priority |
|---|---|---|---|
| **Stage 9A** | `REM-01` (Identity & Delegation), `REM-02` (Claims & Approvals) | `F-01`, `F-02`, `F-03`, `F-05`, `F-11`, `F-13`, `F-15` | **P0** |
| **Stage 9B** | `REM-03` (Integration & Adapter Boundaries) | `F-16`, `F-17`, `F-18` | **P0** |
| **Stage 9C** | `REM-04` (HTTP, Broker & Secrets), `REM-06` (Audit & Recovery) | `F-20`, `F-21`, `F-22`, `F-25`, `F-26` | **P0 / P1** |
| **Stage 9D** | `REM-05` (Policy Wiring), `REM-07` (OS Isolation & Verifier) | `F-09`, `F-10`, `F-24`, `F-27`, `F-28` | **P1** |
| **REM-08** | Remaining Medium & Low Findings | `F-04`, `F-06`, `F-07`, `F-08`, `F-12`, `F-14`, `F-19`, `F-23` | **P2** |

---

## 2. Detailed Remediation Plan (All 28 Findings)

### Stage 9A — Identity, Claims, and Authorization Integrity (`REM-01`, `REM-02`)

#### `F-01` (High, `REM-01`): mTLS `_bind_transport_identity` drops `tenant_id`, `org_id`, and `roles`
- **Affected Component:** `core/actentra_core/identity.py` (`MTLSPrincipalRegistry.register_binding`, `from_dict`, `revoke_principal`, `rotate_certificate`, `_bind_transport_identity`).
- **Root Cause:** `register_binding()` / `from_dict()` / `revoke_principal()` / `rotate_certificate()` omit `tenant_id` and `org_id` when copying `CertificatePrincipalBinding`. `_bind_transport_identity()` overwrites `ctx.tenant_id` with `cert_binding.tenant_id` (default `"default"`) and omits `roles=ctx.roles`.
- **Security Invariant Violated:** Multi-tenant identity binding and RBAC preservation.
- **Proposed Fix:** Preserve `tenant_id` and `org_id` across all `MTLSPrincipalRegistry` operations; in `_bind_transport_identity()`, reject mismatched non-default `ctx.tenant_id != cert_binding.tenant_id` (when both are explicitly set to non-default values, or bind `tenant_id = cert_binding.tenant_id` when `cert_binding.tenant_id != "default"` else `ctx.tenant_id` while rejecting conflicting non-default tenants) and preserve `roles=ctx.roles`.
- **Regression Tests:** mTLS + Bearer token with `tenant-acme` and `roles=("security_admin",)` retains `tenant_id="tenant-acme"` and `roles=("security_admin",)`; conflicting non-default tenants fail closed with `IdentitySecurityError`.
- **Dependencies:** None.
- **Acceptance Criteria:** `tenant_id`, `org_id`, and `roles` are preserved across mTLS binding and conflicts fail closed.

#### `F-02` (High, `REM-01`): `resolve_http_caller_context` unions `allowed_agents` instead of intersecting
- **Affected Component:** `core/actentra_core/identity.py` (`resolve_http_caller_context`).
- **Root Cause:** Line 2757 computes `tuple(dict.fromkeys((*ctx.allowed_agents, *grant.allowed_agents)))`, widening rather than attenuating `allowed_agents`, and line 2709 skips attenuation when `ctx.delegated_by` is pre-configured.
- **Security Invariant Violated:** Authority attenuation on delegation.
- **Proposed Fix:** Compute the **intersection** of `ctx.allowed_agents` and `grant.allowed_agents` (handling `"*"` wildcard properly: `"*"` intersected with `X` yields `X`), and apply attenuation consistently even when `ctx.delegated_by` is pre-set.
- **Regression Tests:** Caller with `allowed_agents=("*",)` presenting a grant with `allowed_agents=("restricted-agent",)` is attenuated to `("restricted-agent",)` and denied for `"any-arbitrary-agent"`.
- **Dependencies:** None.
- **Acceptance Criteria:** Delegation strictly attenuates `allowed_agents`.

#### `F-03` (High, `REM-01`): `DelegationGrant` Ed25519 signature omits `tenant_id` and `cross_tenant_allowed`
- **Affected Component:** `core/actentra_core/identity.py` (`DelegationGrant.payload_bytes`, `to_dict`, `from_dict`, `issue_signed_delegation_grant`, `resolve_http_caller_context`, `DelegationRegistry.validate_grant_binding`).
- **Root Cause:** `tenant_id` and `cross_tenant_allowed` are excluded from `payload_bytes()` and serialization, and `expected_tenant_id` is not passed to `validate_grant_binding()`.
- **Security Invariant Violated:** Cryptographic integrity and tenant isolation of delegation grants.
- **Proposed Fix:** Include `tenant_id` and `cross_tenant_allowed` in `payload_bytes()` (when non-default / `True` for backwards compatibility with existing v1 grants, or unconditionally in v2 payload), `to_dict()`/`from_dict()`, and `issue_signed_delegation_grant()`; pass `expected_tenant_id=ctx.tenant_id` in `resolve_http_caller_context` and parent-chain recursion.
- **Regression Tests:** Tampering `tenant_id` or `cross_tenant_allowed` on a signed grant invalidates `verify_signed_delegation_grant()`; cross-tenant grant presentation fails closed.
- **Dependencies:** None.
- **Acceptance Criteria:** Signed grant tampering is rejected and cross-tenant grant use is blocked.

#### `F-05` (High, `REM-01`): `HUMAN_OPERATOR` with `roles=()` treated as `is_trusted_operator` and `is_approver`
- **Affected Component:** `core/actentra_core/identity.py` (`CallerContext.is_trusted_operator`, `CallerContext.is_approver`, `is_agent_allowed`).
- **Root Cause:** `if self.roles:` only restricts operator/approver status when `self.roles` is non-empty; empty `roles=()` (e.g., OIDC user with no roles claim) falls through to `return True` for `HUMAN_OPERATOR`.
- **Security Invariant Violated:** Least-privilege RBAC and fail-closed authorization.
- **Proposed Fix:** Require explicit operator/admin role (or explicit `approvals:resolve` / `operator` capability for legacy non-RBAC contexts—verify existing tests so legitimate operator fixtures with `roles=()` or `scopes=("approvals:resolve",)` vs unprivileged `roles=()` `crossings:read` work safely: specifically, if `self.roles` is empty, `HUMAN_OPERATOR` must NOT automatically be `is_trusted_operator` unless explicitly granted via `roles` or legacy `scopes`? Wait—let's inspect existing tests in `tests/unit/test_phase1_identity_hardening.py` and `tests/unit/test_phase6_admin_rbac.py` before finalizing!).
- **Regression Tests:** `HUMAN_OPERATOR` with `roles=()` and `scopes=("crossings:read",)` has `is_trusted_operator=False` and `is_approver=False`.
- **Dependencies:** Check existing unit tests for `HUMAN_OPERATOR` fixtures.
- **Acceptance Criteria:** Empty `roles=()` never grants implicit operator/approver privileges.

#### `F-11` (High, `REM-02`): `consume_execution_claim` `"anonymous_executor"` bypass & unchecked `session_id`
- **Affected Component:** `core/actentra_core/receipts.py` (`ReceiptStore.consume_execution_claim`).
- **Root Cause:** `if executor_principal_id != "anonymous_executor" and claim.executor_principal_id != executor_principal_id:` skips principal binding for the magic string `"anonymous_executor"`, and `session_id` is never checked.
- **Security Invariant Violated:** ExecutionClaim principal and session binding.
- **Proposed Fix:** Remove the `"anonymous_executor"` bypass so `claim.executor_principal_id == executor_principal_id` is always enforced; add optional `session_id: str | None = None` parameter and enforce `claim.session_id == session_id` when provided (and pass `session_id` from `AppServices.record_external_outcome`).
- **Regression Tests:** `"anonymous_executor"` cannot consume a claim bound to `"trusted-executor-1"`; mismatched `session_id` is rejected.
- **Dependencies:** Check `services.py` and `tests/unit/test_security_finding_05_external_outcomes.py`.
- **Acceptance Criteria:** Claims are strictly bound to their issued `executor_principal_id` and `session_id`.

#### `F-13` (High, `REM-02`): `claim_crossing_for_execution` skips approval consumption & `frozen` check
- **Affected Component:** `gateway/actentra_gateway/services.py` (`AppServices.claim_crossing_for_execution`).
- **Root Cause:** Accepts `pending.status == "approved"` without calling `claim_approval_for_execution()`, without checking `approval_context_hash`, and without checking `self.boundary.engine.frozen`.
- **Security Invariant Violated:** Single-use approval consumption and emergency freeze enforcement.
- **Proposed Fix:** Reject `claim_crossing_for_execution` when `self.boundary.engine.frozen` (for non-read verbs); when `pending` exists and is `"approved"`, atomically consume it via `claim_approval_for_execution()` and verify `approval_context_hash`.
- **Regression Tests:** Frozen boundary rejects claim; claiming an approved crossing atomically transitions `pending_approval` to `"consumed"`, preventing replay.
- **Dependencies:** None.
- **Acceptance Criteria:** Approved crossings cannot be claimed twice or while frozen.

#### `F-15` (High, `REM-02`): `record_external_outcome` swallows exceptions and clears `dec_constraints`
- **Affected Component:** `gateway/actentra_gateway/services.py` (`AppServices.record_external_outcome`).
- **Root Cause:** `try ... except Exception: dec_constraints = {}` silently clears policy constraints (`require_postcondition`, `require_claim`) on any evaluation error, and omits `tenant_id`/`user_goal`/`declared_by` when rebuilding `ActionEnvelope`.
- **Security Invariant Violated:** Fail-closed postcondition and claim enforcement.
- **Proposed Fix:** Propagate `tenant_id` when rebuilding `ActionEnvelope`; fail closed (return error / record `"unknown"` outcome, never `"success"`) if constraint re-evaluation raises an exception.
- **Regression Tests:** Corrupted/raising constraint evaluation during `record_external_outcome(..., status="success")` fails closed and never promotes to `"succeeded"`.
- **Dependencies:** None.
- **Acceptance Criteria:** Outcome recording never clears constraints on exception.

---

### Stage 9B — Integration and Execution Boundary Integrity (`REM-03`)

#### `F-16` (High, `REM-03`): `MCPStdioProxy` forwards non-`tools/call` unmediated & bypasses pinning/schema on case/whitespace
- **Affected Component:** `gateway/actentra_gateway/mcp_proxy.py` (`MCPStdioProxy.__init__`, `_inspect_tools_list`, `handle_message`, `serve_stdio`).
- **Root Cause:** `allowed_unmediated_methods=None` in `__init__` and `serve_stdio` allows arbitrary JSON-RPC methods (`resources/read`, `sampling/createMessage`, etc.) to bypass `Boundary`; `_inspect_tools_list` pins under unstripped/case-sensitive `name` while `default_mcp_tool_mapper` normalizes `name.strip().lower()`, and `SchemaValidationError` is suppressed during pinning.
- **Security Invariant Violated:** Unified MCP mediation and schema/rug-pull pinning.
- **Proposed Fix:** Default `allowed_unmediated_methods` to a safe protocol handshake allowlist (`DEFAULT_STDIO_UNMEDIATED_METHODS`, e.g., `initialize`, `notifications/initialized`, `tools/list`, `ping`) and reject/deny unallowed non-`tools/call` methods fail-closed; normalize tool names (`name.strip().lower()`) consistently in `_inspect_tools_list` and `handle_message`; do not silently suppress `SchemaValidationError` (mark tool poisoned/blocked if schema is invalid).
- **Regression Tests:** `resources/read` is blocked by default; `" READ_FILE "` cannot bypass `tools/list` `inputSchema` or `_poisoned_tools`.
- **Dependencies:** Check `tests/unit/test_mcp_proxy.py`.
- **Acceptance Criteria:** No unmediated execution methods or case/whitespace pinning bypasses remain.

#### `F-17` (High, `REM-03`): `LangChainToolWrapper` & `LlamaIndexToolWrapper` expose `.underlying` by default & mismatch `input`/`kwargs`
- **Affected Component:** `sdk/python/actentra/adapters/langchain.py`, `sdk/python/actentra/adapters/llamaindex.py`.
- **Root Cause:** Both default `allow_underlying_access=True`, and both pass merged `args_dict` to `Boundary` while passing unmerged `input_val`/`(*args, **kwargs)` to the underlying tool. `LangGraphToolAdapter` preserves pre-wrapped `LangChainToolWrapper` instances with `.underlying` still accessible.
- **Security Invariant Violated:** Adapter parameter parity and bypass resistance.
- **Proposed Fix:** Default `allow_underlying_access: bool = False` in `LangChainToolWrapper`, `wrap_langchain_tool`, `LlamaIndexToolWrapper`, and `wrap_llamaindex_tool` (documenting explicit opt-in if needed); pass the exact canonicalized/merged `args_dict` (or reject conflicting positional `dict` + overriding `kwargs`) to `_execute_underlying()` so the executed parameters always match what `Boundary` authorized.
- **Regression Tests:** `.underlying` raises `PermissionError`/`AttributeError` by default; `wrapper.invoke({"path": "a.txt"}, path="b.txt")` either rejects the conflict or passes the exact evaluated `path="b.txt"` to the underlying tool.
- **Dependencies:** Check `tests/unit/test_phase5_langgraph_langchain.py` and `tests/unit/test_phase5_sdk_and_llamaindex_adapters.py`.
- **Acceptance Criteria:** Evaluated and executed parameters are identical; `.underlying` is locked down by default.

#### `F-18` (Medium, `REM-03`): `FunctionCallAdapter` interpreter eval & quoted SQL schema bypasses
- **Affected Component:** `sdk/python/actentra/adapters/function_calling.py` (`_validate_exec_tokens`, `_validate_and_resolve_sql`, `_strict_json_loads_no_duplicates`).
- **Root Cause:** Exact basename match misses `python3.11`, `python.exe`, `node.exe`, `bash.exe`, combined flags `-lc`/`-ic`; `_SQL_QUALIFIED_TABLE_RE` misses quoted `"other_db"."users"`, `` `other_db`.`users` ``, `[other_db].[users]`; `_strict_json_loads_no_duplicates` accepts `NaN`/`Infinity`.
- **Security Invariant Violated:** Strict adapter input validation.
- **Proposed Fix:** Normalize executable basename (strip `.exe` and version suffixes like `python3.11` -> `python`), detect combined short flags (e.g. `-ic`, `-lc`), reject quoted non-`main` SQL schemas, and reject `NaN`/`Infinity` in `parse_constant`.
- **Regression Tests:** `python3.11 -c`, `python.exe -c`, `bash -lc`, `"other_db"."users"`, and `NaN` are rejected before execution.
- **Dependencies:** None.
- **Acceptance Criteria:** Versioned interpreters, quoted schemas, and non-finite JSON constants fail closed.

---

### Stage 9C — HTTP, Broker, Secrets, Audit, and Recovery (`REM-04`, `REM-06`)

#### `F-20` (High, `REM-04`): `ScopedHTTPExecutor` host override & redirect secret header leakage
- **Affected Component:** `executors/actentra_executors/http.py` (`_check_host_allowed`, `SSRFSafeRedirectHandler.redirect_request`).
- **Root Cause:** `_check_host_allowed` uses `constraints.get("allowed_hosts") or self._allowed_hosts`, allowing policy constraints to widen executor-level `self._allowed_hosts`; `redirect_request` forwards `Authorization`/secret headers to redirected hosts.
- **Security Invariant Violated:** Network destination confinement and credential isolation.
- **Proposed Fix:** Intersect `constraints["allowed_hosts"]` with `self._allowed_hosts` when both are set; in `SSRFSafeRedirectHandler.redirect_request`, strip `Authorization`, `Proxy-Authorization`, `Cookie`, and any secret-injected headers when redirecting to a different origin `(scheme, host, port)`.
- **Regression Tests:** Executor with `allowed_hosts=("trusted.example.com",)` denies `attacker.example.com` even if `constraints["allowed_hosts"]` lists it; 302 redirect to a different host strips `Authorization` / secret headers.
- **Dependencies:** None.
- **Acceptance Criteria:** Host allowlists strictly intersect and redirects never leak secrets cross-origin.

#### `F-21` (High, `REM-04`): `SecretsBroker.revoke_secret()` not persisted to DPAPI & stops redacting revoked secret
- **Affected Component:** `sdk/python/actentra/secrets.py` (`SecretsBroker.revoke_secret`, `_load_dpapi_file`, `_save_dpapi_file`, `rotate_secret`, `redact`).
- **Root Cause:** `revoke_secret()` pops the secret from `_secrets` without calling `_save_dpapi_file()`, `_load_dpapi_file()` does not persist/restore `SecretMetadata`, and `redact()` only iterates active `_secrets.values()`.
- **Security Invariant Violated:** Secret lifecycle integrity and redaction (Invariant I7).
- **Proposed Fix:** Persist DPAPI file on `revoke_secret()`, track revoked/rotated secret values in a bounded `_redaction_values` set (under `self._lock`) so `redact()` continues scrubbing revoked/rotated secrets, and persist metadata alongside DPAPI entries (backwards-compatible with existing v1 string-only DPAPI files).
- **Regression Tests:** Revoked secret stays revoked across `SecretsBroker` reload from DPAPI file and is still redacted by `redact()`.
- **Dependencies:** None.
- **Acceptance Criteria:** Revocation persists across restart and revoked/rotated values remain redacted.

#### `F-22` (High, `REM-04`): `ExecutionBroker` never redacts `worker_resp.result`
- **Affected Component:** `gateway/actentra_gateway/broker.py` (`ExecutionBroker.execute`).
- **Root Cause:** `broker.py` calls `self._secrets_broker.redact(...)` on `worker_resp.error` (line 646) but returns `worker_resp.result` verbatim.
- **Security Invariant Violated:** Secret exfiltration prevention.
- **Proposed Fix:** Recursively redact all strings inside `worker_resp.result` using `self._secrets_broker.redact(...)` before returning or recording in `ReceiptStore`.
- **Regression Tests:** Worker returning `{"leaked": "<secret_value>"}` is redacted to `{"leaked": "[REDACTED]"}`.
- **Dependencies:** `F-21`.
- **Acceptance Criteria:** No raw secret value from `SecretsBroker` can exit `ExecutionBroker` via `result`.

#### `F-25` (High, `REM-06`): `Boundary` drops `tenant_id` on outcome receipts & `verify_audit_bundle()` fails on non-default `tenant_id`/Phase 4 fields
- **Affected Component:** `sdk/python/actentra/boundary.py` (`_execute_internal`), `core/actentra_core/receipts.py` (`recover_pending_outcomes`), `core/actentra_core/checkpoints.py` (`verify_audit_bundle`).
- **Root Cause:** `record_outcome()` calls in `Boundary._execute_internal()` and `recover_pending_outcomes()` omit `tenant_id`; `verify_audit_bundle()` omits `tenant_id` and Phase 4 identity/provenance fields when calling `_compute_entry_hash()`.
- **Security Invariant Violated:** Tamper-evident multi-tenant audit integrity.
- **Proposed Fix:** Pass `tenant_id=envelope.tenant_id` to all `record_outcome()` calls in `boundary.py` and `recover_pending_outcomes()`; pass all Phase 4 fields and `tenant_id` in `verify_audit_bundle()`.
- **Regression Tests:** Multi-tenant `Boundary.execute()` records matching `tenant_id` on both decision and outcome receipts, and `verify_audit_bundle()` returns `ok=True` (and detects tampering when modified).
- **Dependencies:** None.
- **Acceptance Criteria:** Multi-tenant and Phase 4 audit bundles verify cleanly and detect tampering.

#### `F-26` (Medium, `REM-06`): `recover_pending_outcomes()` bricks `execute=False`; `recover_system_state()` strands `'claimed'`; completed idempotency never expires
- **Affected Component:** `core/actentra_core/receipts.py` (`recover_pending_outcomes`, `recover_system_state`, `register_idempotency_key`).
- **Root Cause:** `recover_pending_outcomes()` writes `"unknown"` outcomes for all `ALLOW` decisions lacking an outcome, even `execute=False` crossings that were never claimed/dispatched; `recover_system_state()` only transitions `('executing', 'verification_pending')` and misses `'claimed'`; `register_idempotency_key()` ignores `rec.is_expired` on `completed`/`failed` records.
- **Security Invariant Violated:** Crash recovery correctness and idempotency lifecycle.
- **Proposed Fix:** In `recover_pending_outcomes()`, only mark crossings as `"unknown"` if they actually entered execution (`action_lifecycle.current_state IN ('claimed', 'executing', 'verification_pending', 'reconciliation_required')` or had an `execution_claim`); include `'claimed'` in `recover_system_state()` transition to `'reconciliation_required'`; enforce `rec.is_expired` for `completed`/`failed` records in `register_idempotency_key()` (replacing expired records).
- **Regression Tests:** `execute=False` crossing survives restart without being bricked; `'claimed'` lifecycle transitions to `'reconciliation_required'`; expired completed idempotency record is not replayed.
- **Dependencies:** Check `tests/unit/test_phase7_production_reliability.py` and `test_phase8_complete_hardening.py`.
- **Acceptance Criteria:** Recovery preserves pending `execute=False` crossings, recovers `'claimed'`, and honors idempotency TTL.

---

### Stage 9D — Policy Wiring and Native OS Isolation (`REM-05`, `REM-07`)

#### `F-09` (High, `REM-05`): `evaluate_scoped_policies()` unused in runtime & stateless rate limits
- **Affected Component:** `core/actentra_core/policy.py` (`evaluate_scoped_policies`), `gateway/actentra_gateway/services.py` (`activate_policy_version`, `rollback_policy_version`, `_submit_crossing_locked`).
- **Root Cause:** `evaluate_scoped_policies()` is never called by `AppServices` or `Boundary`, and recreates `PolicyEngine` on every call (resetting rate limits). `activate_policy_version` reloads `self.boundary` globally when `scope_level == "tenant"`.
- **Security Invariant Violated:** Scoped policy enforcement and tenant policy isolation.
- **Proposed Fix:** Wire active scoped `policy_versions` from `ReceiptStore` into `AppServices` evaluation using `evaluate_scoped_policies()` (preserving persistent `PolicyEngine` / `budget_tracker` instances per `(scope_level, scope_target, policy_hash)` instead of recreating statelessly), and stop overwriting the global `self.boundary` engine when activating tenant-specific policies.
- **Regression Tests:** Tenant-scoped policy activated via `AppServices` enforces deny-overrides for that tenant without affecting other tenants, and rate limits persist across calls.
- **Dependencies:** None.
- **Acceptance Criteria:** Scoped policies are enforced at runtime with persistent rate/budget state.

#### `F-10` (Medium, `REM-05`): `Boundary.reload_policy()` detaches persistent `ReceiptStore` from `budget_tracker`
- **Affected Component:** `sdk/python/actentra/boundary.py` (`reload_policy`).
- **Root Cause:** `reload_policy()` creates `new_engine = PolicyEngine(pack)` without calling `new_engine.budget_tracker.set_receipt_store(self._store)`.
- **Security Invariant Violated:** Durable budget enforcement across policy reloads.
- **Proposed Fix:** Call `new_engine.budget_tracker.set_receipt_store(self._store)` in `Boundary.reload_policy()`.
- **Regression Tests:** `boundary.engine.budget_tracker._receipt_store is boundary.receipt_store` after `reload_policy()`.
- **Dependencies:** None.
- **Acceptance Criteria:** Persistent budgets survive `reload_policy()`.

#### `F-24` (High, `REM-07`): `WorkspaceFileVerifier` unpinned intermediate dirs & dangling symlinks satisfy `absent`
- **Affected Component:** `executors/actentra_executors/verifiers.py` (`_resolve_target`, `_compute_file_digest`, `verify`).
- **Root Cause:** Opens `str(path)` directly without `_win_lock_ancestors`/`_posix_open_ancestors`, skips containment check if `fd_real is None`, and uses `Path.exists()`/`is_dir()` which follow symlinks (dangling symlink returns `exists() == False`, passing `absent`).
- **Security Invariant Violated:** Postcondition verification TOCTOU and symlink safety.
- **Proposed Fix:** Use `os.path.lexists()` / `lstat` (or `O_NOFOLLOW` / `FILE_FLAG_OPEN_REPARSE_POINT`) so symlinks/dangling symlinks are detected and rejected rather than followed; fail closed if `fd_real is None`; use ancestor handle/dir_fd verification where supported.
- **Regression Tests:** Dangling symlink fails `absent` and `exists` verification; `fd_real is None` fails closed.
- **Dependencies:** None.
- **Acceptance Criteria:** Verifier never follows symlinks or silently skips containment.

#### `F-27` (High, `REM-07`): Linux Landlock omits `MAKE_SYM`/`MAKE_SOCK`/`MAKE_FIFO` and `control_dir` overlaps `workspace_root`
- **Affected Component:** `gateway/actentra_gateway/isolation/linux_sandbox.py`, `gateway/actentra_gateway/broker.py`.
- **Root Cause:** `_LANDLOCK_RW_MASK` omits `MAKE_SYM`, `MAKE_SOCK`, `MAKE_FIFO`, `MAKE_CHAR`, `MAKE_BLOCK`, `TRUNCATE`, `REFER` (where supported by Landlock ABI); `control_dir` defaults to `receipt_store.db_path.parent`, which if nested under `workspace_root` is granted Landlock access.
- **Security Invariant Violated:** Linux Tier 1 OS filesystem confinement.
- **Proposed Fix:** Add `MAKE_SYM`, `MAKE_SOCK`, `MAKE_FIFO`, `MAKE_CHAR`, `MAKE_BLOCK` (ABI >= 1) and `REFER`/`TRUNCATE` (ABI >= 2/3) to Landlock handled access masks; validate that `control_dir` is disjoint from `workspace_root` (or isolate it in a dedicated temp dir outside `workspace_root`) and fail closed if overlapping.
- **Regression Tests:** Linux CI native Landlock test verifies symlink/FIFO/socket creation outside allowed dirs is blocked and `control_dir` overlap is rejected.
- **Dependencies:** Native Linux CI runner.
- **Acceptance Criteria:** Landlock restricts special file creation and `control_dir` cannot overlap `workspace_root`.

#### `F-28` (High, `REM-07`): macOS Seatbelt unconditionally allows `com.apple.mDNSResponder` when `allow_network=False`
- **Affected Component:** `gateway/actentra_gateway/isolation/macos_sandbox.py` (`_build_seatbelt_profile`).
- **Root Cause:** Line 137 unconditionally emits `(allow mach-lookup (global-name "com.apple.mDNSResponder"))` regardless of `profile.allow_network`.
- **Security Invariant Violated:** macOS Tier 1 network isolation (`allow_network=False`).
- **Proposed Fix:** Emit `(allow mach-lookup (global-name "com.apple.mDNSResponder"))` **only** when `profile.allow_network` is `True`.
- **Regression Tests:** macOS CI native Seatbelt test verifies DNS/mDNS lookup fails when `allow_network=False` and Python worker still starts cleanly.
- **Dependencies:** Native macOS CI runner.
- **Acceptance Criteria:** `allow_network=False` blocks `mDNSResponder` on macOS.

---

### `REM-08` — Remaining Medium and Low Findings

| Finding | Component | Root Cause & Proposed Fix |
|---|---|---|
| **`F-04`** (Medium) | `identity.py:2570` | Remove `or header_audience` fallback; `expected_audience` must come only from server config. |
| **`F-06`** (Medium) | `identity.py:1746-1754` | In `validate_lifecycle()`, if `expected_session_id is not None` and `self.session_id is None`, fail closed (`IdentitySecurityError`). |
| **`F-07`** (Medium) | `identity.py:2998` | Reject `_RESERVED_SYSTEM_IDENTIFIERS` in unauthenticated loopback `x-actentra-identity` and set `authenticated=False` (or verify `LOCAL_PROCESS` semantics against existing tests). |
| **`F-08`** (Low) | `identity.py:763` | Reject `ttl_seconds <= 0` in `DelegationRegistry.register_grant()` with `IdentitySecurityError` instead of creating `expires_at=None`. |
| **`F-12`** (Medium) | `warrants.py:189-198` | Fail closed (`return False, ...`) on malformed `current_time_iso` or naive ISO timestamps instead of suppressing `ValueError` or raising `TypeError`. |
| **`F-14`** (Medium) | `receipts.py:2088, 2365` | Clear prior `approval_decisions` for `crossing_id` inside `add_pending_approval()` when replacing a pending approval. |
| **`F-19`** (Medium) | `client.py:161-180` | Map non-JSON 5xx `HTTPError` with `execute=True` to `status="unknown"`; disable automatic `HTTPRedirectHandler` so auth headers cannot leak on 307/308; reject missing `request_id` when expected. |
| **`F-23`** (Low) | `fs.py:221-228` | Accept `isinstance(allowed_ext, (list, tuple, set, frozenset))` in `LocalFSExecutor._check_constraints()`. |

---

## 3. Execution Order & Commit Strategy
1. **Commit 1:** `ACTENTRA_PHASE9_REMEDIATION_PLAN.md` (this plan).
2. **Commit 2 (Stage 9A):** `REM-01` + `REM-02` fixes & regression tests.
3. **Commit 3 (Stage 9B):** `REM-03` fixes & regression tests.
4. **Commit 4 (Stage 9C):** `REM-04` + `REM-06` fixes & regression tests.
5. **Commit 5 (Stage 9D):** `REM-05` + `REM-07` fixes & regression tests.
6. **Commit 6 (REM-08):** Remaining Medium/Low fixes & regression tests.
7. **Commit 7 (Final Validation & Reports):** Full suite, Phase 8 Mode A/B scenarios, `ACTENTRA_PHASE9_SECURITY_INVARIANTS.md`, `ACTENTRA_PHASE9_REMEDIATION_REPORT.md`.
