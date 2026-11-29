# Actentra — Phase 2 Cross-Platform Mypy & CI Remediation Report

**Date:** 2026-11-29  
**Repository:** `SiddardhaShayini/Actentra`  
**Branch:** `release/phase1-phase2-integrity`  
**Failing Run Investigated:** `https://github.com/SiddardhaShayini/Actentra/actions/runs/46252868828`

---

## 1. Root Cause

In both `sdk/python/actentra/secrets.py` and `executors/actentra_executors/fs.py`, Windows `ctypes.Structure` classes were declared inside `if sys.platform == "win32":` blocks, while functions and methods defined at module/class scope outside those guards referenced them:

1. `sdk/python/actentra/secrets.py`: `_DataBlob` was declared under `if sys.platform == "win32":` (line 23), and referenced 6 times inside `dpapi_protect()` and `dpapi_unprotect()` (lines 41, 42, 47, 77, 78, 83).
2. `executors/actentra_executors/fs.py`: `_BY_HANDLE_FILE_INFORMATION` was declared under `if sys.platform == "win32":` (line 46) alongside `_kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)`, and referenced 5 times in `LocalFSExecutor._win_*` methods (lines 268, 300, 390, 425, 455).

When `mypy` ran on `ubuntu-latest` or `macos-latest`, it skipped the `if sys.platform == "win32":` blocks and reported 11 `[name-defined]` errors (`_DataBlob` in 6 places, `_BY_HANDLE_FILE_INFORMATION` in 5 places).

Additionally, inspection of `tests/unit/test_secrets_broker.py` showed `test_secrets_broker_redact_and_boundary_i7` used a Windows-only resource string (`r"path:C:\work\a.txt"`), which would fail canonicalization on POSIX runners.

---

## 2. Implementation Changes

1. **[sdk/python/actentra/secrets.py](sdk/python/actentra/secrets.py):**
   - Changed the `_DataBlob` declaration guard from `if sys.platform == "win32":` to `if TYPE_CHECKING or sys.platform == "win32":`.
   - Preserved the exact `ctypes.Structure` layout, runtime `sys.platform != "win32"` `SecretsError` guards in `dpapi_protect()` / `dpapi_unprotect()`, and zero Windows API initialization on non-Windows.
2. **[executors/actentra_executors/fs.py](executors/actentra_executors/fs.py):**
   - Separated `_BY_HANDLE_FILE_INFORMATION` into `if TYPE_CHECKING or sys.platform == "win32":` while keeping `_kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)` and all Win32 `argtypes`/`restype` bindings strictly inside `if sys.platform == "win32":`.
   - On Linux/macOS at runtime, `TYPE_CHECKING` is `False`, so `_BY_HANDLE_FILE_INFORMATION` is not defined and `ctypes.WinDLL("kernel32")` is never called (`_kernel32 is None`, `_INVALID_HANDLE_VALUE == -1`).
3. **Why `if TYPE_CHECKING or sys.platform == "win32":` is the right solution:**
   - It exposes the exact `ctypes.Structure` definitions to `mypy` across all target platforms (`linux`, `darwin`, `win32`) without `Any`, `# type: ignore`, or disabling mypy checks, and with zero runtime side effects on non-Windows platforms.

---

## 3. Regression Tests Added & Updated

- **[tests/unit/test_secrets_broker.py](tests/unit/test_secrets_broker.py):**
  - Updated `test_secrets_broker_redact_and_boundary_i7` to use a portable workspace path (`f"path:{(tmp_path / 'a.txt').resolve().as_posix()}"`).
  - Added `test_dpapi_rejects_non_windows_platforms` (verifies `dpapi_protect` and `dpapi_unprotect` raise `SecretsError` on `linux` and `darwin`).
  - Added `test_secrets_module_imports_cleanly_on_posix_without_windll` (subprocess check verifying `actentra.secrets` imports cleanly under simulated `linux` and `darwin` without defining `_DataBlob` or calling `ctypes.WinDLL`).
- **[tests/unit/test_fs_executor.py](tests/unit/test_fs_executor.py):**
  - Added `test_fs_module_does_not_initialize_windll_on_posix` (subprocess check verifying `actentra_executors.fs` imports cleanly under simulated `linux` without calling `ctypes.WinDLL`, leaving `_kernel32 is None` and `_INVALID_HANDLE_VALUE == -1`).

---

## 4. Local Verification Results (Windows 11, Python 3.12.12)

```powershell
uv run --no-sync ruff check core executors gateway sdk cli tests setup.py
# -> All checks passed!

uv run --no-sync mypy --platform linux --python-version 3.12
# -> Success: no issues found in 43 source files

uv run --no-sync mypy --platform darwin --python-version 3.12
# -> Success: no issues found in 43 source files

uv run --no-sync mypy
# -> Success: no issues found in 43 source files

uv run --no-sync pytest -o addopts= -q -rs
# -> 427 passed, 14 skipped in 103.48s
```

The 14 skips on Windows are identical to Phase 2 baseline: 7 loopback socket skips (`WinError 10013`), 5 Windows symlink/junction privilege skips, and 2 POSIX-only `dir_fd`/`mkfifo` skips.

---

## 5. GitHub Actions Validation Results

**Run URL:** `https://github.com/SiddardhaShayini/Actentra/actions/runs/46253836177` (commit `abd07bb`)

| Platform (`Python 3.12`) | `Install dependencies` | `Lint with ruff` | `Type-check with mypy` | `Run full test suite` | `Build wheel and sdist` | `Clean-venv CLI/SDK smoke` | Overall |
|---|---|---|---|---|---|---|---|
| `windows-latest` | **Passed** | **Passed** | **Passed** | **Passed** | **Passed** | **Passed** | **success** |
| `ubuntu-latest` | **Passed** | **Passed** | **Passed** | **Failed** | Skipped | Skipped | **failure** |
| `macos-latest` | **Passed** | **Passed** | **Passed** | **Failed** | Skipped | Skipped | **failure** |

### Verified Resolution of Mypy Issue
- `Type-check with mypy` now **passes on all three operating systems** (`ubuntu-latest`, `macos-latest`, and `windows-latest`), confirming `_DataBlob` and `_BY_HANDLE_FILE_INFORMATION` are resolved cross-platform without Win32 runtime initialization on POSIX.

### Remaining Platform-Specific Test Suite Issue (`ubuntu-latest` & `macos-latest`)
- Both `ubuntu-latest` and `macos-latest` failed in `Run full test suite` because `canonicalize_windows_path()` (`core/actentra_core/canonicalize.py:186`) intentionally rejects Windows drive-letter paths (`C:/...`, `C:\...`) when `os.name != "nt"`, while ~28 pre-existing test files (`tests/unit/test_canonicalize.py`, `tests/golden/test_golden_sdk_cli.py`, `tests/unit/test_policy.py`, `tests/unit/test_receipts.py`, `tests/unit/test_warrants.py`, `tests/unit/test_coordination.py`, etc.), `corpus/benign/sample_actions.jsonl`, `policies/examples/starter.yaml`, and `actentra demo` (`cli/actentra_cli/main.py`) still use hardcoded `path:C:/work/...` / `path:C:\work\...` fixtures.
- Resolving those ~28 legacy test files and `actentra demo` for POSIX portability (either via `tmp_path` fixtures / `os.name == "nt"` guards on Windows-specific canonicalization tests without weakening `_canonicalize_posix_path`) is the remaining blocker for green `ubuntu-latest` and `macos-latest` `pytest` runs.

