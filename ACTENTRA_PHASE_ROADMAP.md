# Actentra Phase 0 — Phased Implementation Roadmap & Migration Strategy

**Status:** Phase 0 Architecture Specification (Design Only — No Source Modifications)  
**Baseline:** `actentra` `0.1.0a1`  
**Objective:** Evolve Actentra from an in-process Python mediation library into a dual-mode (Embedded SDK + Isolated Gateway) AI execution security infrastructure without breaking Mode A ergonomics.

---

## 1. Phase Overview

| Phase | Name | Primary Goal | Breaking API Changes? |
|---|---|---|---|
| **Phase 1** | Core Security Hardening & Fail-Closed Fixes | Close all P0/P1/P2 deterministic core, adapter, claim, and outcome-truthfulness gaps identified in the audit. | **Minimal / Opt-in** (strict flags default `False` in `LOCAL_DEV`, `True` in `CONTROLLED_PILOT`+). |
| **Phase 2** | `AdapterContract v1` & Multi-Protocol Expansion | Formalize `AdapterContract v1`; add Anthropic-native adapter, MCP HTTP/SSE, full JSON Schema validation, and TS/JS Gateway client. | **Additive** (existing `FunctionCallAdapter` & `LangChainToolWrapper` preserved as wrappers). |
| **Phase 3** | Broker-Worker Split & Native OS Isolation (Mode B MVP) | Separate `ExecutionBroker` from `IsolatedWorker` with Win32 AppContainer/Job Objects and Linux namespaces/Landlock/seccomp; move `SecretsBroker` out of worker reach. | **Mode B New Architecture** (Mode A `Boundary` API unchanged). |
| **Phase 4** | Enterprise Identity, Off-Host Anchoring & Tier-2 MicroVM | Add OIDC/JWT federation, off-host WORM `CheckpointAnchor`, Tier-2 Hyper-V/microVM backend for untrusted MCP/plugins, and cross-platform adversarial CI. | **Additive**. |

---

## 2. Detailed Phase Specifications & Acceptance Criteria

### Phase 1: Core Security Hardening & Fail-Closed Fixes
**Scope:**
1. **Fail-Closed Claim Gate:** Remove the `except Exception: claim = None` fallback in `AppServices._dispatch_and_record()` (`gateway/actentra_gateway/services.py#L844-L847`). If a claim cannot be issued (unless an already-claimed approved crossing is explicitly passed), abort dispatch and transition lifecycle to `failed`.
2. **Outcome Truthfulness:**
   - Introduce explicit `ExecutionOutcome` status distinction: `verified_success`, `unverified_completed` (`locally_observed`), `failed` (pre-dispatch/clean error), and `unknown_indeterminate` (network timeout, connection drop after send, worker crash).
   - Update `ScopedHTTPExecutor.execute()` (`executors/actentra_executors/http.py#L586-L615`) and `Boundary` / `AppServices` so timeouts/mid-flight transport errors record `unknown_indeterminate`, and HTTP 4xx/5xx responses are classified explicitly rather than silently indistinguishable from 2xx `success`.
3. **Action-Context Approval Binding:** Add `action_hash_v2` (or `context_hash` alongside `canonical_hash`) binding `provenance`, `max_taint`, `intent`, and `policy_version` into `PendingApprovalRecord` (`core/actentra_core/receipts.py`) and `Boundary.grant_approval()` (`sdk/python/actentra/boundary.py#L618`).
4. **Strict Adapter Input Validation:**
   - Fix `FunctionCallAdapter.execute_call()` (`function_calling.py#L524`) to reject non-str/non-dict `arguments` instead of coercing to `{}`.
   - Fix `MCPStdioProxy.handle_message()` (`mcp_proxy.py#L176`) to reject falsy non-dict `arguments` (e.g., `[]`, `""`, `0`, `False`).
   - Add `strict_identity` enforcement in `Boundary` and `AppServices` for `CONTROLLED_PILOT` and `EXTERNAL_PRODUCTION` profiles.

**Acceptance Criteria (Phase 1):**
- [ ] Regression tests prove `AppServices._dispatch_and_record()` never invokes an executor when `issue_execution_claim()` raises.
- [ ] Regression tests prove `FunctionCallAdapter` and `MCPStdioProxy` reject `arguments: []`, `arguments: 123`, and `arguments: false` fail-closed before policy evaluation.
- [ ] Regression tests prove `ScopedHTTPExecutor` timeout records `unknown_indeterminate` in `ReceiptStore` and blocks blind retry under idempotency.
- [ ] Approval replay test proves an approval granted under `trusted` provenance is rejected if the action is re-submitted under `untrusted` provenance.

---

### Phase 2: `AdapterContract v1` & Multi-Protocol Expansion
**Scope:**
1. Define `AdapterRequest v1` and `CrossingResponse v1` schemas in `actentra_core.adapters` (strictly deterministic, no fuzzy text parsing in core).
2. Implement `AnthropicToolAdapter` (`tool_use` / `tool_result` blocks) in `sdk/python/actentra/adapters/`.
3. Upgrade `MCPStdioProxy` to enforce full JSON Schema validation against pinned `inputSchema` and gate non-`tools/call` methods via policy.
4. Implement `MCPHTTPAdapter` for MCP Streamable HTTP / SSE transports in `actentra_gateway`.
5. Publish thin TypeScript/JavaScript Mode B client SDK (`@actentra/sdk`) targeting `/v1/crossings`.

**Acceptance Criteria (Phase 2):**
- [ ] `AdapterRequest v1` JSON Schema validated on all adapter outputs before `build_envelope()`.
- [ ] MCP `tools/call` with missing required fields or wrong property types (per `tools/list` `inputSchema`) is rejected before dispatch.
- [ ] Anthropic `tool_use` -> `ActionEnvelope` -> `tool_result` round-trip verified with `ActionBlockedError` and `PostconditionFailedError` mapping.
- [ ] Existing Mode A `FunctionCallAdapter` and `LangChainToolWrapper` public APIs pass all existing unit tests without signature breakage.

---

### Phase 3: Broker-Worker Split & Native OS Isolation (Mode B MVP)
**Scope:**
1. Implement `ExecutionBroker` in `actentra_gateway` separating control plane (`AppServices`, `PolicyStore`, `ReceiptStore`, `SecretsBroker`) from worker execution.
2. Implement authenticated local IPC (`Win32NamedPipeTransport` with DACL + `GetNamedPipeClientProcessId`; `UnixSocketTransport` with `0700` dir + `SO_PEERCRED`).
3. Implement Tier-1 `WorkerSandbox` backends:
   - **Windows 11:** `Win32JobObject` (`KILL_ON_JOB_CLOSE`, memory/process/time limits, UI restrictions) + AppContainer / Restricted Token + scoped NTFS ACLs.
   - **Linux:** `unshare` (`pid`, `mnt`, `net`, `ipc`, `user`) + `Landlock` FS rules + `seccomp-bpf` + `cgroups v2`.
4. Implement `BrokerEgressProxy` so `SecretsBroker` credentials never enter worker memory or environment variables.
5. Route `MCPStdioProxy` (`serve_stdio`) downstream servers through Tier-1/Tier-2 isolated workers instead of raw `subprocess.Popen`.

**Acceptance Criteria (Phase 3):**
- [ ] Adversarial test on Windows 11 & Linux: a compromised worker attempting to read `ReceiptStore` DB, `SecretsBroker` store, or files outside `workspace_root` is denied by OS kernel (`PermissionError` / `ERROR_ACCESS_DENIED`).
- [ ] Adversarial test: a compromised worker attempting raw TCP/UDP egress (bypassing `ScopedHTTPExecutor`) is blocked by `CLONE_NEWNET` (Linux) / AppContainer network isolation (Windows 11).
- [ ] Worker crash/timeout kills all descendant processes (`KILL_ON_JOB_CLOSE` / `cgroups v2`) and records `unknown_indeterminate` in `ReceiptStore`.

---

### Phase 4: Enterprise Identity, Off-Host Anchoring & High-Assurance Isolation
**Scope:**
1. Add OIDC/JWT token verifier in `actentra_core.identity` / `actentra_gateway.http_service` (alongside existing mTLS and static bearer maps).
2. Implement remote append-only `CheckpointAnchor` (e.g., S3 Object Lock / WORM HTTP anchor) and KMS/HSM signer interface for `KeyRing`.
3. Add Tier-2 isolation backend (Hyper-V-isolated container on Windows 11; Firecracker/Kata or hardened rootless OCI `--network=none` on Linux) for untrusted third-party MCP servers and arbitrary code execution.
4. Establish cross-platform CI matrix running Windows 11 and Linux OS-isolation and FS-race adversarial suites.

**Acceptance Criteria (Phase 4):**
- [ ] `EXTERNAL_PRODUCTION` profile startup fails closed unless an off-host `CheckpointAnchor` and non-local `KeyRing` custody are verified.
- [ ] Untrusted MCP server running in Tier-2 worker cannot exploit shared host-kernel FS/network paths.
- [ ] Cross-platform CI passes all FS race, symlink/reparse, mTLS, and isolation tests on both Windows 11 and Linux.

---

## 3. API Compatibility & Migration Strategy

1. **Mode A (`actentra` Python SDK):**
   - `Boundary.execute()`, `Boundary.run()`, `FunctionCallAdapter`, and `LangChainToolWrapper` remain **source-compatible** across Phases 1–4.
   - Behavioral hardening (strict identity, rejecting raw callables, rejecting coerced malformed args) is gated by `SecurityProfile`:
     - `LOCAL_DEV`: preserves permissive defaults with deprecation warnings logged for `caller_context=None` and raw `fn=` lambdas.
     - `CONTROLLED_PILOT` & `EXTERNAL_PRODUCTION`: enforces strict mode fail-closed.
2. **Mode B (`actentra_gateway`):**
   - Existing `/v1/crossings`, `/v1/approvals/*`, `/v1/health` REST contracts remain compatible; new fields (`outcome_status: "unknown_indeterminate"`, `contract_version: "1"`) are additive.
   - Operators migrating from in-process `actentra_gateway` to isolated Mode B deploy `actentra gateway serve --isolated` (which enables `ExecutionBroker` + `WorkerSandbox` instead of in-process `ExecutorRegistry` dispatch).

---

## 4. Summary of Unresolved Architectural Decisions

| ID | Decision | Options | Impacted Phase |
|---|---|---|---|
| **UAD-1** | Action-hash v2 vs. separate `context_hash` | Bump `envelope_version="2"` vs. add `context_hash` to `PendingApprovalRecord` | Phase 1 |
| **UAD-2** | HTTP 4xx/5xx outcome classification | `unverified_completed` vs. policy-configurable `failed` for 5xx | Phase 1 |
| **UAD-3** | Mode B IPC wire encoding | Length-prefixed `canonicalize_json` (zero-dep) vs. Protobuf/gRPC | Phase 3 |
| **UAD-4** | Windows 11 Tier-1 token primitive | AppContainer (stronger default deny) vs. Restricted Token + Low IL (simpler workspace ACLs) | Phase 3 |
| **UAD-5** | Worker lifecycle model | Per-crossing ephemeral spawn vs. session-scoped warm pool with scrub | Phase 3 |
| **UAD-6** | Windows 11 Tier-2 minimum requirement | Mandatory Hyper-V/WSL2 for untrusted MCP vs. documented AppContainer fallback on Windows Home | Phase 4 |
