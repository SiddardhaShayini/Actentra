# Actentra Phase 0 — Mode B Isolation Design & Platform Trade-Offs

**Status:** Phase 0 Architecture Specification (Design Only — No Source Modifications)  
**Target Platforms:** Windows 11 (x64/ARM64) and Linux (x86_64/ARM64)  
**Scope:** Architecture evaluation and concrete specification for Mode B (Isolated Execution Gateway).

---

## 1. Isolation Architecture Alternatives Compared

We evaluate three viable isolation architectures for executing tools and third-party plugins (e.g., MCP servers) in Mode B. **Containers alone are not assumed sufficient** because default container configurations share the host kernel, often permit broad syscalls or outbound networking, and on Windows 11 require careful distinction between process-isolated vs. Hyper-V-isolated modes.

| Criterion | Alt 1: Native OS Sandboxing | Alt 2: Container-Based Isolation (OCI) | Alt 3: Separate Worker Processes + Restricted OS Identities (+ Tiered MicroVM) |
|---|---|---|---|
| **Mechanism** | **Linux:** `namespaces` (user/mnt/pid/net/ipc) + `seccomp-bpf` + `Landlock` LSM + `cgroups v2`.<br>**Windows 11:** AppContainer / Restricted Token + Low Integrity Level + Job Objects + NTFS ACLs + WFP. | **Linux:** Rootless Podman/containerd + `--network=none` + `--read-only` + custom `seccomp` + `cap-drop=ALL`.<br>**Windows 11:** Docker Desktop (WSL2 Linux VM) or native Windows Containers (Process vs. Hyper-V). | **Broker-Worker split:** Unprivileged worker OS user/token per trust domain with OS sandbox primitives (Alt 1) for **Tier 1** (first-party executors), plus **Tier 2** Hyper-V/microVM (Firecracker/Kata/Hyper-V container) for untrusted third-party MCP/code. |
| **Windows 11 Feasibility** | **High (Native).** Win32 `CreateRestrictedToken`, `CreateAppContainerProfile`, `CreateJobObjectW`, `SetInformationJobObject`, and NTFS DACLs are built into Windows 11 Home/Pro/Enterprise without Docker/WSL2. | **Medium / Fragile.** Native Windows process-isolated containers are heavy (multi-GB base images) and require Windows Pro/Enterprise; Docker Desktop relies on WSL2 VM (poor fit for native Windows path/DPAPI workflows). | **High.** Tier 1 uses native Win32 Restricted Tokens + AppContainer + Job Objects; Tier 2 optionally uses Hyper-V isolation (Pro/Enterprise) or WSL2 microVM when executing untrusted third-party binaries. |
| **Linux Feasibility** | **High (Native).** `unshare`/userns, `Landlock` (kernel >= 5.13), `seccomp-bpf`, and `cgroups v2` are standard on modern Linux distros. (Note: unprivileged userns may be restricted by `apparmor_restrict_unprivileged_userns` on Ubuntu 24.04+). | **High.** Rootless Podman/containerd is mature on Linux, provided `--network=none`, `--read-only`, `no-new-privileges`, and `seccomp` are explicitly enforced. | **High.** Tier 1 uses unprivileged UID + `Landlock` + `seccomp` + `netns` + `cgroups v2`; Tier 2 uses Kata/Firecracker or hardened rootless OCI (`--network=none`). |
| **Security Properties** | Strong FS/network/process containment without container daemon overhead; still shares host kernel. | Good FS/mount/network isolation *only when hardened*; weak if run with default Docker flags, host network, or root UID. | **Strongest defense-in-depth:** Separates Gateway Control Plane (secrets, DB, signing keys) from Worker; matches isolation strength to workload trust tier. |
| **Portability** | **Medium:** Requires OS-specific sandbox backend (`win32_sandbox.py` vs. `linux_sandbox.py`) behind a unified Python `WorkerSandbox` interface. | **High on Linux, Low on Windows 11** for native Windows workloads. | **High:** Unified `ExecutionBroker` + IPC protocol across Windows 11 and Linux, with pluggable OS worker backends. |
| **Operational Complexity** | **Low-Medium:** No external container daemon required; single Python/OS-native service. | **Medium-High:** Requires OCI runtime (Podman/Docker), image lifecycle, volume mount management. | **Medium:** Tier 1 requires zero external daemons; Tier 2 (microVM/Hyper-V) is opt-in for untrusted third-party plugins. |
| **Resource Overhead** | **Very Low:** ~10–30 MB RAM and <50 ms spawn per Python worker. | **Medium:** ~50–200 MB RAM + image storage + slower cold start. | **Tiered:** ~15–30 MB for Tier 1 workers; ~100–250 MB for Tier 2 microVM/Hyper-V workers. |

### Recommendation

**Adopt Alternative 3 (Broker-Worker Architecture with Tiered OS Isolation):**
- **Tier 1 (First-Party Executors: `LocalFSExecutor`, `ScopedSQLiteExecutor`, `ScopedHTTPExecutor`):** Isolated Worker Processes using **Native OS Sandboxing** (Linux: unprivileged UID + `netns` + `Landlock` + `seccomp-bpf` + `cgroups v2`; Windows 11: Restricted Token / AppContainer + Job Object + NTFS ACLs).
- **Tier 2 (Untrusted Third-Party Plugins / MCP Servers / Arbitrary Code):** Isolated via **Hyper-V / MicroVM boundary** (Linux: Firecracker/Kata or hardened rootless OCI with `--network=none`; Windows 11: Hyper-V-isolated container or WSL2-isolated sandbox). Where Tier 2 virtualization is unavailable (e.g., Windows 11 Home without Hyper-V), Tier 1 AppContainer + Job Object is used with an explicit `SecurityProfile` downgrade warning (never claiming VM-grade isolation).

---

## 2. Mode B Component Architecture

```mermaid
flowchart TB
    subgraph ControlPlane["Gateway Control Plane (Zone 1 - High Privilege)"]
        SVC["AppServices & PolicyEngine"]
        DB["ReceiptStore (SQLite WAL)"]
        VAULT["SecretsBroker (DPAPI / KMS)"]
        BRK["ExecutionBroker"]
        EGR["Broker Egress Proxy (HTTP/S + DNS Pinning)"]
        VER["Independent Verifier (WorkspaceFileVerifier)"]
    end

    subgraph IPC["Authenticated Local IPC"]
        PIPE["Win32 Named Pipe (DACL + GetNamedPipeClientProcessId) / Linux UDS (0600 + SO_PEERCRED)"]
    end

    subgraph Worker["Isolated Worker (Zone 2 - Low Privilege)"]
        SHIM["actentra_worker Shim"]
        EXEC["Scoped Executor or Sandboxed MCP Subprocess"]
    end

    SVC --> BRK
    BRK <--> VAULT
    BRK <--> PIPE <--> SHIM --> EXEC
    SHIM -.->|"Outbound HTTP via Broker Proxy (No Raw Creds)"| EGR
    BRK --> VER
    BRK --> DB
```

---

## 3. Detailed Isolation Controls

### 3.1 Filesystem Restrictions (OS-Enforced)
- **Control Plane Protection:** The SQLite `ReceiptStore`, policy YAML files, Ed25519 signing keys, and `SecretsBroker` store have OS ACLs permitting access **only** to the Gateway Control Plane service account. Workers have **zero** filesystem access to these paths.
- **Linux Workers:** Private mount namespace (`CLONE_NEWNS`) with `pivot_root` to a minimal read-only rootfs, `/proc` mounted with `hidepid=2`, and **Landlock LSM** rules granting `LANDLOCK_ACCESS_FS_READ_FILE` / `WRITE_FILE` *only* on the specific `workspace_root` (or single file) authorized by the `Warrant`.
- **Windows 11 Workers:** Worker runs under a dedicated **AppContainer SID** (or Restricted Token with Low Integrity Level). NTFS ACLs on `workspace_root` are scoped to the worker SID (or a per-session workspace directory), while all other user profile paths (`%USERPROFILE%`, `.ssh`, `.aws`, `.gemini`) remain inaccessible by default under AppContainer. `LocalFSExecutor` handle/reparse-point checks (`executors/actentra_executors/fs.py`) remain active as defense-in-depth.

### 3.2 Network Restrictions
- **Zero Direct Egress from Workers:**
  - **Linux:** Worker runs in an isolated network namespace (`CLONE_NEWNET`) with only `lo` (no default route, no raw sockets, no LAN/metadata `169.254.169.254` reachability).
  - **Windows 11:** AppContainer without `internetClient` / `privateNetworkClientServer` capabilities blocks all outbound sockets at the kernel/WFP layer.
- **Brokered Egress:** All `http.*` actions are either executed by the **Broker Egress Proxy** (running `ScopedHTTPExecutor` in a dedicated network-only worker/proxy) or tunneled over the authenticated IPC channel. This guarantees DNS pinning and SSRF blocking (`executors/actentra_executors/http.py`) cannot be bypassed by raw `socket` calls inside a worker.

### 3.3 Process & Resource Limits
- **Windows 11 (`Job Objects`):** Every worker is assigned to a Win32 Job Object with:
  - `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` (guarantees no orphan child processes when Broker terminates/crashes).
  - `JOB_OBJECT_LIMIT_ACTIVE_PROCESS` (e.g., `1` for first-party executors, bounded `N` for MCP servers).
  - `JOB_OBJECT_LIMIT_PROCESS_MEMORY` & `JOB_OBJECT_LIMIT_JOB_MEMORY` (prevents OOM DoS).
  - `JOB_OBJECT_LIMIT_PROCESS_TIME` / wall-clock watchdog.
  - `JOB_OBJECT_BASIC_UI_RESTRICTIONS` (blocks clipboard, desktop, and window-handle shatter attacks).
- **Linux (`cgroups v2` + `rlimits` + `PID namespace`):**
  - `CLONE_NEWPID` prevents signaling or inspecting host processes.
  - `cgroups v2` enforces `memory.max`, `pids.max`, and `cpu.max`.
  - `PR_SET_NO_NEW_PRIVS` + `seccomp-bpf` allowlist blocks `ptrace`, `mount`, `kexec_load`, `bpf`, and raw socket families.

### 3.4 Credential Isolation
- `SecretsBroker` (`sdk/python/actentra/secrets.py`) resides **exclusively** in the Gateway Control Plane.
- Workers **never** receive `ACTENTRA_SECRET_*` environment variables, DPAPI blobs, or raw API keys.
- When an `http.*` action references `secret:<name>`, the Broker resolves the secret and injects the header inside the **Broker Egress Proxy** immediately before TLS transmission, and redacts any echoed secret from the response before returning it to the worker or agent.

### 3.5 IPC Security
- **Transport:**
  - **Linux:** Unix Domain Socket (`AF_UNIX`) in a `0700` runtime directory; Broker verifies `SO_PEERCRED` (`uid`, `pid`) matches the spawned worker.
  - **Windows 11:** Named Pipe (`\\.\pipe\actentra-broker-<id>`) created with `FILE_FLAG_FIRST_PIPE_INSTANCE` and an explicit `SECURITY_DESCRIPTOR` DACL granting access *only* to the Broker SID and the specific Worker SID; Broker verifies `GetNamedPipeClientProcessId()`.
- **Framing & Auth:** 4-byte big-endian length prefix + UTF-8 canonical JSON (max 2 MiB, matching `_MAX_LINE_BYTES` in `mcp_proxy.py#L22`). Every dispatch carries a single-use Ed25519-signed `Warrant` bound to `(crossing_id, canonical_hash, worker_id, exp)`.

### 3.6 Worker Lifecycle & Crash Recovery
1. **Spawn & Handshake:** Broker creates Job Object / cgroup + IPC endpoint -> spawns worker -> verifies peer PID/UID -> sends `Warrant` + `ActionEnvelope`.
2. **Execution Watchdog:** Broker starts wall-clock timer (`decision.constraints.get("timeout_seconds", 30.0)`).
3. **Timeout / Crash Handling:**
   - If the worker exceeds timeout or crashes mid-execution, Broker terminates the entire Job Object / cgroup (`TerminateJobObject` / `cgroup.kill`).
   - If execution had already started (`executing` state), Broker records `outcome_unknown` (`unknown_indeterminate`)—**never** `failed`—and marks the idempotency record `reconciliation_required` (`ReconciliationRequiredError` in `core/actentra_core/lifecycle.py`).
4. **Startup Recovery:** On Gateway restart, `ReceiptStore.recover_system_state()` (`gateway/actentra_gateway/services.py#L182`) identifies any `claimed`/`executing` crossings without a terminal receipt and transitions them to `unknown_indeterminate` pending operator reconciliation, while OS Job Object / PID cleanup ensures no orphan workers survive.

---

## 4. Unresolved Isolation Decisions

1. **Windows 11 AppContainer vs. Restricted Token + Low IL:** AppContainer provides stronger default isolation (no network, no user-profile read) but requires explicit capability/ACL setup for every workspace directory; Restricted Token + Low IL is simpler for arbitrary `workspace_root` paths but requires careful DACL hardening. *Prototype benchmark needed in Phase 3.*
2. **Worker Pooling vs. Per-Crossing Ephemeral Spawn:** Ephemeral spawn per crossing eliminates cross-crossing state leakage in workers but adds ~20–50 ms latency; session-scoped warm workers with `Job Object` reset reduce latency but require strict memory/temp-dir scrubbing between crossings.
