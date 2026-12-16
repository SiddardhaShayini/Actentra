# Actentra — Phase 10 Independent Security Re-Audit Checklist & Test Matrix

**Tested Baseline `main` Commit:** `eb9025d` (`Merge pull request #23 from SiddardhaShayini/security/phase9-remediation-cross-platform`)
**Audit Branch:** `security/phase10-independent-reaudit`
**Host Environment:** Windows 11 (`AMD64`), Python `3.12.12`

This independent audit checklist defines the adversarial verification scope prior to testing. Every item will be evaluated by inspecting the actual implementation and writing independent, isolated adversarial tests in `tests/security_phase10/` (without copying or modifying existing Phase 9 regression tests).

---

## 1. Original 28-Finding Verification Checklist

| Finding | Group | Component | Independent Adversarial Challenge |
|---|---|---|---|
| `F-01` | A (`REM-01`) | `identity.py` (`MTLSPrincipalRegistry`, `_bind_transport_identity`) | Preserve `tenant_id`, `org_id`, `roles`; reject conflicting non-default tenant/org/principal; test `from_dict`, `rotate_certificate`, `revoke_principal`, and forged `x-actentra-tenant-id` headers. |
| `F-02` | A (`REM-01`) | `identity.py` (`resolve_http_caller_context`) | Test `allowed_agents` intersection vs union; test `ctx.delegated_by` pre-set bypass; test nested delegation chains and `("*",)` wildcard attenuation. |
| `F-03` | A (`REM-01`) | `identity.py` (`DelegationGrant`, `DelegationRegistry`) | Tamper `tenant_id`, `cross_tenant_allowed`, `allowed_agents`, `scopes`, `expires_at` post-signing; test cross-tenant grant presentation, replay, and v1/v2 payload backwards-compatibility edge cases. |
| `F-04` | A (`REM-08`) | `identity.py` (`resolve_http_caller_context`) | Supply `x-actentra-audience` header when `expected_token_audience` is set or `None`; test OIDC `aud` list vs string mismatch. |
| `F-05` | A (`REM-01`) | `identity.py` (`CallerContext`) | Test `HUMAN_OPERATOR` with `roles=()`, `roles=("viewer",)`, `roles=("",)`, `scopes=("approvals:resolve",)` for `is_trusted_operator`, `is_approver`, `is_agent_allowed`. |
| `F-06` | A (`REM-08`) | `identity.py` (`CallerContext.validate_lifecycle`) | Test `session_id=None` when `expected_session_id` is set; test expired `expires_at`, malformed `expires_at`, revoked token. |
| `F-07` | A (`REM-08`) | `identity.py` (`resolve_http_caller_context`) | Test unauthenticated loopback (`loopback_dev`) with `_RESERVED_SYSTEM_IDENTIFIERS`, case/whitespace variants (`" SYSTEM "`), and `authenticated` flag. |
| `F-08` | A (`REM-08`) | `identity.py` (`DelegationRegistry.register_grant`) | Test `ttl_seconds <= 0`, `ttl_seconds = 0`, `ttl_seconds = -1`, `NaN`/`inf` TTLs, and expired grant cleanup. |
| `F-09` | E (`REM-05`) | `policy.py`, `services.py` | Test `evaluate_scoped_policies()` runtime wiring in `AppServices`; test tenant isolation on `activate_policy_version` / `rollback_policy_version`; test rate-limit persistence, missing/invalid/conflicting policies, and `Boundary` vs `AppServices` parity. |
| `F-10` | E (`REM-05`) | `boundary.py` (`reload_policy`) | Test `budget_tracker._receipt_store` after `reload_policy()`; test budget exhaustion across reloads and concurrent reload during execution. |
| `F-11` | B (`REM-02`) | `receipts.py`, `services.py` | Test `"anonymous_executor"` principal bypass; test `session_id` mismatch/None; test claim modification, replay, expiration, revocation, and cross-tenant claim consumption. |
| `F-12` | B (`REM-08`) | `warrants.py` (`verify_warrant`) | Test malformed `current_time_iso`, naive ISO timestamps, malformed `expires_at`, warrant action/resource/tenant mismatch. |
| `F-13` | B (`REM-02`) | `services.py` (`claim_crossing_for_execution`) | Test `frozen=True` bypass; test concurrent/duplicate `claim_crossing_for_execution` on single-use approval; test `approval_context_hash` mismatch; test approval expiry during execution. |
| `F-14` | B (`REM-08`) | `receipts.py` (`add_pending_approval`) | Test quorum re-proposal clearing prior `approval_decisions`; test self-approval / SoD bypass. |
| `F-15` | B (`REM-02`) | `services.py` (`record_external_outcome`) | Force constraint evaluation exception; verify fail-closed outcome (`unknown`, never `success`); test outcome failure reporting when external execution fails or vice versa. |
| `F-16` | C (`REM-03`) | `mcp_proxy.py` (`MCPStdioProxy`, `MCPStreamableHTTPHandler`) | Test unmediated JSON-RPC methods (`resources/read`, `prompts/get`, `sampling/createMessage`, batch requests, notifications); test case/whitespace tool name normalization; test `SchemaValidationError` poisoning; test rug-pull schema mutation. |
| `F-17` | C (`REM-03`) | `langchain.py`, `llamaindex.py` | Test `.underlying` access by default and via `LangGraphToolAdapter`; test `input_val` + `kwargs` conflict/parity; test `arun`/`ainvoke`/`acall` async paths and alternate methods (`run`, `_run`, `batch`). |
| `F-18` | C (`REM-03`) | `function_calling.py` | Test versioned/`.exe`/full-path interpreters (`python3.12.exe`, `/usr/bin/python3`, `py -c`, `pwsh -c`); test combined flags (`-ic`, `-lc`); test quoted SQL schemas (`"db"."tbl"`, `` `db`.`tbl` ``, `[db].[tbl]`); test `NaN`/`Infinity` JSON and duplicate keys. |
| `F-19` | C (`REM-08`) | `client.py` (`ActentraGatewayClient`) | Test HTTP 301/302/307/308 redirect handling; test 5xx `HTTPError` with `execute=True` and `execute=False`; test missing `request_id` and malformed JSON responses. |
| `F-20` | D (`REM-04`) | `http.py` (`ScopedHTTPExecutor`) | Test `constraints["allowed_hosts"]` intersection vs override; test cross-origin redirect header stripping (`Authorization`, `Proxy-Authorization`, `Cookie`, injected secret headers); test DNS rebinding / PinningDNSResolver / IPv6 / malformed URLs. |
| `F-21` | D (`REM-04`) | `secrets.py` (`SecretsBroker`) | Test DPAPI revocation persistence across restart; test redaction of revoked & rotated secrets; test expired secrets, concurrent access, and secret leakage in errors/receipts. |
| `F-22` | D (`REM-04`) | `broker.py` (`ExecutionBroker`) | Test recursive redaction of `worker_resp.result` (nested dicts, lists, tuples, exceptions, non-string types); test cross-tenant result isolation. |
| `F-23` | G (`REM-08`) | `fs.py` (`LocalWorkspaceFSExecutor`) | Test `allowed_extensions` as `list`, `tuple`, `set`, `frozenset`, case variations, and double extensions. |
| `F-24` | G (`REM-07`) | `verifiers.py` (`WorkspaceFileVerifier`) | Test dangling symlinks on `absent` and `exists`; test `fd_real is None` fail-closed; test intermediate directory traversal / race / Windows handle locking. |
| `F-25` | F (`REM-06`) | `boundary.py`, `receipts.py`, `checkpoints.py` | Test `tenant_id` on outcome receipts across all `Boundary` execution paths; test `verify_audit_bundle()` with non-default `tenant_id` and Phase 4 fields; test tampering, deletion, reordering, cross-tenant substitution. |
| `F-26` | F (`REM-06`) | `receipts.py` (`recover_pending_outcomes`, `recover_system_state`, `register_idempotency_key`) | Test `execute=False` preservation across recovery; test `'claimed'` lifecycle transition to `'reconciliation_required'`; test completed/failed idempotency TTL expiration; test duplicate outcome insertion. |
| `F-27` | G (`REM-07`) | `linux_sandbox.py`, `broker.py` | Inspect Landlock ABI rights (`MAKE_SYM`, `MAKE_SOCK`, `MAKE_FIFO`, `MAKE_CHAR`, `MAKE_BLOCK`, `REFER`, `TRUNCATE`) and `control_dir` overlap validation. Test natively if Linux available, else mark NOT TESTED. |
| `F-28` | G (`REM-07`) | `macos_sandbox.py` | Inspect `com.apple.mDNSResponder` gating on `allow_network`. Test natively if macOS available, else mark NOT TESTED. |

---

## 2. Additional Integrations & Neighboring Components Checklist

- `AnthropicToolAdapter` (`sdk/python/actentra/adapters/anthropic.py`)
- `GoogleGenAIToolAdapter` (`sdk/python/actentra/adapters/google_genai.py`)
- `LangGraphToolAdapter` (`sdk/python/actentra/adapters/langchain.py`)
- `MCPStreamableHTTPHandler` (`gateway/actentra_gateway/mcp_proxy.py`)
- `ActentraHTTPServer` (`gateway/actentra_gateway/http_service.py`) — route auth, tenant header handling, admin endpoints, error serialization
- `ScopedSQLiteExecutor` (`executors/actentra_executors/sqlite.py`) — authorizer bypasses, ATTACH/PRAGMA/URI filenames
- `Boundary` (`sdk/python/actentra/boundary.py`) — `@boundary.guard`, `execute`, `run`, `check`, async paths, `claim_crossing`

---

## 3. Re-Audit H: Failure, Concurrency & Recovery Checklist

- Concurrent approval consumption (`claim_approval_for_execution` / `claim_crossing_for_execution` race)
- Concurrent policy reload during execution
- Interrupted SQLite transaction / simulated crash between claim, execution, and outcome persistence
- Timeout / executor exception / postcondition verification failure propagation
- Duplicate idempotency key concurrent submission

---

## 4. New Vulnerability Discovery Focus

- Phase 9 diffs (`identity.py`, `services.py`, `policy.py`, `mcp_proxy.py`, `http.py`, `secrets.py`, `broker.py`, `verifiers.py`, `client.py`, `langchain.py`, `llamaindex.py`, `function_calling.py`)
- Unaudited or lightly audited modules: `http_service.py`, `worker.py`, `protocol.py`, `isolation/tier2.py`, `isolation/win32_sandbox.py`, `audit_export.py`, `handoffs.py`, `coordination.py`, `warrants.py`, `claims.py`, `budgets.py`, `cli/main.py`
