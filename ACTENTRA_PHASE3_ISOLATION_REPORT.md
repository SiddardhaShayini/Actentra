# Actentra Phase 3 — Isolation Implementation & Validation Report

- **Branch:** `security/phase3-isolated-execution-gateway` (based on `main` commit `2db625a`)
- **Package version:** `actentra==0.1.0a1`
- **Host evaluated:** `Windows-11-10.0.26300-SP0` (AMD64)

---

## 1. Summary of Implemented Capabilities

| Area | Files | Status |
| :--- | :--- | :--- |
| Authenticated IPC Protocol v1 | `core/actentra_core/ipc.py`, `core/actentra_core/__init__.py` | Implemented & runtime-tested |
| OS Sandbox Contracts & Capability Profiles | `gateway/actentra_gateway/isolation/base.py`, `gateway/actentra_gateway/isolation/__init__.py` | Implemented & runtime-tested |
| Windows 11 Tier 1 Sandboxes (Restricted Low-IL + AppContainer + Job Objects + ACLs) | `gateway/actentra_gateway/isolation/win32_sandbox.py` | Implemented & runtime-tested (both Low-IL sandbox shell and Medium-IL Windows 11 host) |
| Linux Tier 1 Sandbox (Namespaces + Landlock LSM + rlimits) | `gateway/actentra_gateway/isolation/linux_sandbox.py` | **Implemented & type-checked (`mypy`), NOT runtime-tested** (no Linux kernel/WSL2 distro/Docker runtime on host) |
| Tier 2 MicroVM Interface & Probe | `gateway/actentra_gateway/isolation/tier2.py` | Implemented & runtime-tested fail-closed (`SandboxViolationError`, `available=False`) |
| Isolated Worker Process (`python -m actentra_gateway.worker`) | `gateway/actentra_gateway/worker.py` | Implemented & runtime-tested |
| Mode B Execution Broker & HTTP Gateway Integration | `gateway/actentra_gateway/broker.py`, `gateway/actentra_gateway/http_service.py`, `gateway/actentra_gateway/__init__.py` | Implemented & runtime-tested |
| Phase 3 Test Suite | `tests/unit/test_phase3_isolated_gateway.py` | 9/9 passed (both Low-IL sandboxed and Medium-IL Windows 11 host) |

---

## 2. Key Technical Findings & Fixes Applied

1. **Windows 11 Low-IL DLL Initialization (`lpDesktop` fix)**:
   - On Windows 11 Medium-IL hosts (`BypassSandbox: true`), `Win32RestrictedSandbox.spawn()` initially failed inside `python -m actentra_gateway.worker` when importing `_ctypes` / `_ssl` under Low Integrity Level (`S-1-16-4096`) because `STARTUPINFOEXW.StartupInfo.lpDesktop` defaulted to `None`.
   - Setting `si.StartupInfo.lpDesktop = ""` with `CREATE_NO_WINDOW` resolved `_ctypes` / `_ssl` initialization while keeping UI isolation enabled.
2. **Process Limit Compatibility with `uv` Venv Shims**:
   - On Windows, `.venv\Scripts\python.exe` spawns `sys._base_executable` as a nested child process, hitting Job Object `ActiveProcessLimit = 1`. `ExecutionBroker` resolves `sys._base_executable` paired with sanitized `PYTHONPATH` so workers start in 1 process.
3. **Antigravity Sandbox vs. Medium-IL Windows 11 Host Integrity Context**:
   - Inside an already-sandboxed Low-IL terminal (`0x1000`), Windows does not allow raising `control_dir` SACLs to Medium IL (`0x2000`) or creating nested AppContainer processes (`winerr=87`).
   - Re-running the Phase 3 suite directly on the real Medium-IL (`0x2000`, `TokenMandatoryPolicy = 3`) Windows 11 host (`BypassSandbox: true`) actively executed and verified kernel enforcement: Low-IL worker `NO_READ_UP`/`NO_WRITE_UP` denials (`PermissionError`) against `control_dir`, Job Object `ActiveProcessLimit = 1` child-spawn denial (`WinError 1816`), timeout process-tree kill, and `Win32AppContainerSandbox` (`Access is denied`).

---

## 3. Verification Results (Latest Post-Edit Runs)

### 3.1 Static Analysis & Type Checking
- `.\.venv\Scripts\ruff.exe check .`: **All checks passed!** (exit code 0)
- `.\.venv\Scripts\mypy.exe`: **Success: no issues found in 56 source files** (exit code 0)

### 3.2 Phase 3 Isolation Suite (`tests/unit/test_phase3_isolated_gateway.py`)
- **Terminal sandboxed run:** `9 passed in 3.85s` (`0 skipped`, `0 failed`)
- **Medium-IL Windows 11 host run (`BypassSandbox: true`):** `9 passed in 3.01s` (`0 skipped`, `0 failed`)
  - Covered behaviors:
    1. `test_ipc_protocol_hmac_expiry_replay_and_size_bounds`
    2. `test_worker_runtime_enforces_hashes_and_capabilities`
    3. `test_broker_end_to_end_fs_sql_path_escape_and_claim_fail_closed`
    4. `test_broker_never_falls_back_to_mode_a_on_sandbox_failure`
    5. `test_broker_credential_isolation_and_http_redaction`
    6. `test_broker_crash_recovery_timeout_and_tampered_worker_response`
    7. `test_win32_os_kernel_enforcement_fs_process_and_appcontainer`
    8. `test_linux_sandbox_fails_closed_on_non_linux_and_tier2_fails_closed`
    9. `test_http_server_with_execution_broker_routes_protocol_execute`

### 3.3 Full Regression Suite
- `.\.venv\Scripts\pytest.exe`: **517 passed, 9 skipped in 78.76s (0:01:18)** (exit code 0)
  - Includes all Phase 1 security hardening tests, Phase 2 adapter conformance tests (508 baseline + 9 new Phase 3 tests = 517 passed; the 9 skipped tests are pre-existing baseline skips).

### 3.4 Packaging & Isolated Wheel Import
- `uv build --offline --out-dir dist-phase3`: **exit code 0** — built `dist-phase3\actentra-0.1.0a1.tar.gz` and `dist-phase3\actentra-0.1.0a1-py3-none-any.whl` including `actentra_core/ipc.py`, `actentra_gateway/broker.py`, `actentra_gateway/worker.py`, and `actentra_gateway/isolation/*`.
- Isolated wheel import check (`uv run --offline --isolated --no-project --with dist-phase3\actentra-0.1.0a1-py3-none-any.whl ...`): output **`PHASE3_WHEEL_OK 0.1.0a1 True True`** (exit code 0).

---

## 4. Explicit Limitations & Unvalidated Environments

- **Linux Kernel Runtime (`LinuxNamespaceSandbox`)**: Not executed on a Linux kernel during this run because the workstation has no Linux host, installed WSL2 distro, or Docker runtime; only Windows non-Linux fail-closed behavior and `mypy` type checking are verified here.
- **Tier 2 MicroVM (`Tier2MicroVMSandbox`)**: Implemented as an explicit prerequisite probe + fail-closed interface (`available=False` on this Windows 11 host); real Hyper-V/Firecracker VM spawning is deferred until a host hypervisor/microVM runtime is provisioned.
- **Low-IL Outbound Socket Filtering (`Win32RestrictedSandbox`)**: OS kernel network blocking on Windows 11 requires `Win32AppContainerSandbox` (0 network capabilities) or Tier 2 microVM; when `allow_network=True` under `Win32RestrictedSandbox`, outbound destination/IP filtering is enforced by `ScopedHTTPExecutor` in the isolated worker and documented honestly via `IsolationGuarantees(os_enforces_network=False)`.
- **Pre-existing Working Tree Modification Preserved**: `examples/real_agent_demo/actentra_real_agent_demo.ipynb` remained unstaged/unmodified throughout Phase 3 work.
