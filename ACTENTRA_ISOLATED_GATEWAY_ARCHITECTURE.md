# Actentra Isolated Execution Gateway Architecture (Phase 3)

## 1. Overview & Security Invariant

Actentra Phase 3 implements **Mode B: Isolated Execution Gateway** alongside **Mode A: Embedded Python SDK**, sharing one deterministic security core (`actentra_core`).

Core invariant:

> **The agent requests actions. The broker authorizes actions. The worker executes only authorized actions within OS-enforced restrictions.**

Trust and process separation:

1. **Untrusted / Partially Trusted Agent / Client**: Submits `AdapterRequest` or `GatewayProtocol v1` (`POST /v1/protocol/execute`) payloads. Cannot invoke executors, access `ReceiptStore`, read `SecretsBroker`, or spawn workers directly.
2. **Authoritative Execution Broker (`actentra_gateway.broker.ExecutionBroker`)**: Owns `AppServices`, `Boundary`, `PolicyEngine`, `ReceiptStore`, `SecretsBroker`, and `WorkspaceFileVerifier`. Evaluates policy, enforces approval-context integrity (`compute_approval_context_hash`), acquires single-use execution claims fail-closed, extracts only action-authorized secrets, spawns an OS-isolated worker, verifies signed worker results, runs postcondition checks, and writes hash-chained audit receipts.
3. **OS-Isolated Worker (`actentra_gateway.worker.WorkerRuntime`, `python -m actentra_gateway.worker`)**: Holds zero policy authority, zero `ReceiptStore` access, zero full `SecretsBroker` access, and no arbitrary user callbacks. Accepts only HMAC-authenticated, bounded, unexpired, non-replayed `WorkerExecutionRequest` messages and runs registered first-party scoped executors (`LocalFSExecutor`, `ScopedSQLiteExecutor`, `ScopedHTTPExecutor`).
4. **Protected Resources & Credentials**: Control directory (`receipts.db`, checkpoints, signing state) and host secrets remain outside worker authority; workspace/SQLite/network capabilities are narrowed per worker invocation.

**Fail-closed Mode B rule**: Mode B never silently falls back to Mode A (`Boundary.execute()`). If OS sandbox creation, claim issuance, worker startup, or IPC verification fails, execution is blocked (`status="blocked"`) or marked indeterminate (`status="unknown"`), never silently downgraded.

---

## 2. Mode A vs. Mode B Trust Boundaries

| Property | Mode A (Embedded SDK) | Mode B (Isolated Gateway: `ExecutionBroker`) |
| :--- | :--- | :--- |
| Execution space | In-process Python callables / executors | Separate OS-sandboxed subprocess per action (`python -m actentra_gateway.worker`) |
| Policy & receipt authority | Shared Python process with caller | Isolated in Broker control plane; workers have no access |
| Secret access | `SecretsBroker` instance in process | Broker holds full `SecretsBroker`; worker receives only `scoped_secrets` referenced by `decision.constraints["secret_headers"]` |
| Filesystem control | Python-level `LocalFSExecutor` root check | Executor path check **plus** OS sandbox (Windows MIC/ACL/AppContainer; Linux namespaces + Landlock LSM; macOS Seatbelt) |
| Process / memory caps | Caller host OS limits | Win32 Job Objects (`ActiveProcessLimit`, `ProcessMemoryLimit`) / Linux POSIX `rlimit` (`RLIMIT_AS`, `RLIMIT_CPU`, `RLIMIT_NPROC`, `RLIMIT_FSIZE`); macOS Seatbelt does not enforce these limits |
| Arbitrary Python callbacks | Supported | Disallowed in isolated workers |
| Silent fallback to Mode A | N/A | **Forbidden** (`SandboxViolationError` / failure returns `blocked` or `failure`) |

---

## 3. Authenticated Broker–Worker IPC Protocol v1 (`core/actentra_core/ipc.py`)

Broker-to-worker communication uses length-prefixed (`>I` big-endian uint32 header) canonical JSON frames over dedicated OS pipes (`stdin`/`stdout`), with explicit `close_fds=True` / `PROC_THREAD_ATTRIBUTE_HANDLE_LIST` handle whitelisting.

- **Protocol version**: `IPC_PROTOCOL_VERSION = "1"`
- **Max frame size**: `MAX_IPC_MESSAGE_BYTES = 2 * 1024 * 1024` (2 MiB)
- **Ephemeral session key**: `generate_ipc_secret()` generates a fresh 256-bit key per worker via `os.urandom(32)`, passed once via `ACTENTRA_WORKER_IPC_KEY` and immediately popped from `os.environ` by `WorkerRuntime` startup (`main()`).
- **Authentication**: `compute_ipc_mac()` / `verify_ipc_mac()` compute constant-time `hmac-sha256:<hex>` over `canonicalize_json(payload_without_mac)`.
- **Anti-replay & freshness**: `generate_ipc_nonce()` (128-bit hex nonce), `issued_at`, `expires_at` (`DEFAULT_IPC_TTL_SECONDS = 60.0`), and worker-side `seen_nonces` tracking in `validate_and_decode_worker_request()`.

### 3.1 `WorkerExecutionRequest`

Fields verified on receipt by `validate_and_decode_worker_request()` and `WorkerRuntime.handle_request_dict()`:

- Identity & correlation: `protocol_version`, `request_id`, `worker_id`, `broker_id`, `claim_id`, `crossing_id`, `session_id`
- Integrity hashes: `canonical_hash` (recomputed via `compute_action_hash()`), `approval_context_hash` (recomputed via `compute_approval_context_hash(envelope, policy_version=...)`)
- Authorization & payload: `envelope`, `decision` (must satisfy `decision.verdict.permits_execution`), `allowed_tools` (checked against both worker CLI capability profile and request allowlist)
- Scoped credentials: `scoped_secrets` (`dict[str, str]` containing only secrets named by `secret:<NAME>` inside `decision.constraints["secret_headers"]`)
- Freshness & MAC: `issued_at`, `expires_at`, `nonce`, `mac`

### 3.2 `WorkerExecutionResponse`

Fields verified by `validate_and_decode_worker_response()`:

- Binding checks: `protocol_version`, constant-time `mac`, exact match of `request_id`, `worker_id`, `broker_id`, `claim_id`, and `canonical_hash`
- Outcome truth: `outcome_status` strictly in `{"success", "failure", "unknown"}`, optional `result`, `error`, `error_type`, `evidence`, `completed_at`

---

## 4. Tiered OS Worker Isolation (`gateway/actentra_gateway/isolation/`)

Every sandbox backend returns an `IsolationGuarantees` descriptor explicitly declaring which controls are enforced by the OS kernel versus executor checks:

| Backend (`IsolationBackendName`) | `os_enforces_fs_write` | `os_enforces_fs_read_control_dir` | `os_enforces_fs_read_host` | `os_enforces_network` | `os_enforces_process_limit` | `os_enforces_memory_limit` | `os_enforces_handle_isolation` | `os_enforces_ui_isolation` |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| `win32_restricted` | `True` | `True` (when Broker >= Medium IL) | `False` | `False` (executor `ScopedHTTPExecutor`) | `True` (Job Object) | `True` (Job Object) | `True` (`HANDLE_LIST`) | `True` (`CREATE_NO_WINDOW`) |
| `win32_appcontainer` | `True` | `True` | `True` | `True` (0 network capabilities) | `True` (Job Object) | `True` (Job Object) | `True` (`HANDLE_LIST`) | `True` (`CREATE_NO_WINDOW`) |
| `linux_namespace_landlock` | `True` | `True` | `True` | `not profile.allow_network` (`CLONE_NEWNET`) | `True` (`RLIMIT_NPROC`) | `True` (`RLIMIT_AS`) | `True` (`close_fds=True`) | `True` |
| `linux_landlock_seccomp` | `True` | `True` | `True` | `not profile.allow_network` (seccomp) | `True` (`RLIMIT_NPROC`) | `True` (`RLIMIT_AS`) | `True` (`close_fds=True`) | `False` |
| `macos_seatbelt` | `True` | `True` (explicit control-directory deny rule) | `True` | `not profile.allow_network` (deny-by-default) | `False` | `False` | `True` (`close_fds=True`) | `False` |

### 4.1 Tier 1: Windows 11 (`win32_sandbox.py`)

- **`Win32RestrictedSandbox` (default Windows Tier 1)**:
  - Creates a restricted token via `CreateRestrictedToken(..., DISABLE_MAX_PRIVILEGE, ...)` and lowers integrity level to Low IL (`S-1-16-4096`) via `SetTokenInformation(..., TokenIntegrityLevel, ...)`.
  - Applies explicit handle inheritance whitelisting via `InitializeProcThreadAttributeList` / `UpdateProcThreadAttribute(PROC_THREAD_ATTRIBUTE_HANDLE_LIST, [stdin_r, stdout_w, stderr_w])`.
  - Sets `si.StartupInfo.lpDesktop = ""` so standard Windows DLL initialization (`_ctypes`, `_ssl`, `ole32`/`user32`) succeeds cleanly under Low IL when spawned from Medium IL without leaking interactive desktop access (`CREATE_NO_WINDOW`).
  - Spawns suspended via `CreateProcessAsUserW`, attaches a Win32 Job Object (`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`, `JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION`, `ActiveProcessLimit = profile.max_processes`, `ProcessMemoryLimit = profile.max_memory_bytes`), and resumes execution.
  - Supports mandatory integrity ACL helpers: `protect_control_directory()` adds Low-IL `SYSTEM_MANDATORY_LABEL_NO_WRITE_UP | SYSTEM_MANDATORY_LABEL_NO_READ_UP` SACL (`S-1-16-4096`) on `control_dir` when running at Medium+ IL (`get_current_integrity_rid() >= 0x2000`), and `grant_low_il_workspace()` grants Low-IL access to `workspace_root` / `temp_dir`.
  - `_default_python_worker_executable()` resolves `sys._base_executable` + explicit `PYTHONPATH` so `uv`-managed venv shims do not spawn a secondary child interpreter against `ActiveProcessLimit = 1`.
- **`Win32AppContainerSandbox` (`select_tier1_sandbox(require_appcontainer=True)`)**:
  - Creates per-worker AppContainer SID via `CreateAppContainerProfile`, attaches `SECURITY_CAPABILITIES` (0 network capabilities; denies `allow_network=True` fail-closed), sets explicit `HANDLE_LIST` and Job Object limits, and deletes the AppContainer profile on cleanup.
  - Injects `SYSTEMROOT`, `SystemDrive`, and `WINDIR` cleanly into the sanitized environment block.

### 4.2 Tier 1: Linux (`linux_sandbox.py`)

- **`LinuxNamespaceSandbox`**:
  - Fails closed with `SandboxViolationError` on non-Linux hosts (`sys.platform != "linux"`).
  - On Linux hosts allowing unprivileged namespaces, applies `unshare(CLONE_NEWUSER | CLONE_NEWIPC | CLONE_NEWNS | (CLONE_NEWNET if not allow_network))`, maps namespace root only to the launching UID/GID, grants read access to the configured Python import paths, then applies POSIX `rlimit` and Landlock LSM path rules.
  - When the host restricts unprivileged namespaces (such as Ubuntu runners with AppArmor user-namespace restrictions), it still fails closed unless Landlock filesystem rules succeed; network-disabled workers additionally receive a seccomp filter denying socket syscalls. This fallback does not claim namespace-based UI isolation.

### 4.3 Tier 1: macOS (`macos_sandbox.py`)

- **`MacOSSeatbeltSandbox`**:
  - Uses the operating system's `sandbox-exec` Seatbelt facility with a generated deny-by-default profile; refuses to run if `sandbox-exec` is unavailable or profile creation fails.
  - Allows worker execution and runtime/import-path reads, workspace/temp/SQLite-parent writes, and denies the control directory explicitly. Outbound networking is allowed only when requested by the worker profile.
  - Reports process, memory, and UI limits as not enforced by this backend.

### 4.4 Tier 2: MicroVM / Hyper-V Interface (`tier2.py`)

- `check_tier2_availability()` inspects host virtualization/microVM readiness (`docker`, `wsl`, verified Hyper-V isolation daemon on Windows; `/dev/kvm`, `firecracker` on Linux).
- `Tier2MicroVMSandbox.spawn()` fails closed with `SandboxViolationError` when prerequisites are unavailable, refusing any silent downgrade to Tier 1 or Mode A.

---

## 5. Broker Request Lifecycle & Crash Recovery (`broker.py`, `http_service.py`)

1. **HTTP / GatewayProtocol v1 entry (`http_service.py`)**: `ActentraHTTPServer`, `create_gateway_server()`, and `serve_http()` accept `execution_broker: ExecutionBroker | None = None`. When configured, `POST /v1/protocol/execute` with `execute=True` routes through `ExecutionBroker.execute_gateway_request()`.
2. **Caller & Policy Gate**: `ExecutionBroker` enforces `crossings:propose` scope/operator identity, normalizes the `GatewayProtocol v1` action via shared `parse_gateway_request()`, evaluates policy + approval bindings through `Boundary.evaluate()` / `AppServices`, and stops (`status="blocked"`) on non-permitting verdicts (`DENY`, `ASK`, `BLOCK`).
3. **Fail-Closed Execution Claim**: Acquires a single-use execution claim (`store.issue_execution_claim(...)`). Exceptions leave `executed=False` and return `status="blocked"`.
4. **Operation-Scoped Secret Resolution**: Calls `_extract_scoped_secrets(decision, secrets_broker=...)` so only explicitly authorized secret names are placed into `WorkerExecutionRequest.scoped_secrets`.
5. **Sandboxed Execution & Truthful Outcomes**:
   - Pre-spawn / sandbox failure -> `status="blocked"`, `executed=False`.
   - Worker timeout -> `terminate_tree()`, outcome recorded as `"unknown"` (never claimed `"success"`).
   - Worker crash / EOF / exit code != 0 / tampered MAC / hash mismatch -> outcome recorded as `"unknown"`.
   - Broker-side `WorkspaceFileVerifier` postcondition check -> finalizes receipt (`"verified"` -> `"success"`, `"refuted"` -> `"failure"`, `"indeterminate"` / `"error"` -> `"unknown"`).
6. **Crash Recovery**: `ExecutionBroker.reconcile_interrupted_executions()` delegates to `ReceiptStore.recover_system_state()`, moving interrupted `executing` / `verification_pending` actions and `in_flight` idempotency keys into `reconciliation_required` while expiring stale claims, leases, and approvals.
