# Actentra Phase 2 — Cross-Platform Compatibility & POSIX Security Verification Report

**Date:** 2026-11-29  
**Repository:** `SiddardhaShayini/Actentra`  
**Base Commit:** `65b9957c2c7bfbb2541c1bebef43e0eded28510c` (`main`)  
**Staged Candidate (Not Published):** `actentra==0.1.0a1` (`0.1.0a0` preserved untouched)  
**Local Execution Environment:** Windows 11 (`Windows-11-10.0.26300-SP0`), Python `3.12.12`, `uv 0.10.2`

---

## 1. Initial Repository State & Baseline

- **Base Commit:** `65b9957c2c7bfbb2541c1bebef43e0eded28510c`
- **Python & Tooling:** Python `3.12.12`, `pytest 9.2.0`, `ruff 0.17.4`, `mypy 2.4.1`, `hypothesis 6.170.15`, `cryptography 50.0.2`, `pyyaml 6.0.3`, `typer 0.29.1`, `pydantic 2.14.3`, `jsonschema 4.26.0`, `psutil 7.2.2`.
- **Preserved User Modification:** `examples/real_agent_demo/actentra_real_agent_demo.ipynb` (`+14` unstaged lines adding Kaggle `/kaggle/working/Actentra/core` `sys.path` cell) was preserved untouched.
- **Phase 1 Baseline Collection:** `427` tests collected (`417 passed, 10 skipped` in sandboxed Windows run).

---

## 2. Explanation of Phase 1 vs. Earlier Test-Count Difference

| Run | Total Collected | Passed | Skipped | Exact Cause of Difference |
|---|---:|---:|---:|---|
| `ACTENTRA_11_TESTER_FEEDBACK_AUDIT.md` (unsandboxed Windows) | 424 | 423 | 1 | Only `test_fs_executor.py:207` (Windows symlink privilege) skipped. |
| Phase 1 (`ACTENTRA_PHASE1_RELEASE_INTEGRITY_REPORT.md`, sandboxed Windows) | 427 | 417 | 10 | `+3` new tests in `tests/unit/test_release_packaging.py` (`424 -> 427`). `+9` additional skips due to Windows sandbox restrictions: **7** loopback socket permission skips (`WinError 10013`) + **2** additional Windows junction/symlink privilege skips (`test_fs_executor.py:187`, `test_phase3_fs_race_confinement.py:301`). Zero tests were removed, renamed, or weakened. |
| Phase 2 (after adding POSIX/cross-process suites, sandboxed Windows) | 438 | 424 | 14 | `+11` new tests (`7` in `test_posix_fs_security.py`, `4` in `test_cross_process_persistence.py`). On Windows, `4` of the `11` skipped (`2` Windows symlink privilege skips + `2` POSIX-only `dir_fd`/`mkfifo` skips). |

---

## 3. Files Changed & Reasons

| File | Change & Reason |
|---|---|
| [executors/actentra_executors/fs.py](executors/actentra_executors/fs.py) | Added macOS `fcntl.F_GETPATH` descriptor path resolution in `_get_fd_real_path`; wrapped `create_parents=True` `os.open` in `ExecutorError`; added `_posix_verify_dir_fd` identity + containment re-check before `os.replace` (`fs.write`) and `os.unlink` (`fs.delete`); added `O_NONBLOCK` on POSIX `fs.read` to prevent FIFO hang. |
| [executors/actentra_executors/verifiers.py](executors/actentra_executors/verifiers.py) | Replaced symlink-following `Path.open("rb")` in `WorkspaceFileVerifier._compute_file_digest` with explicit symlink rejection, `O_NOFOLLOW`/`O_NONBLOCK` descriptor open on POSIX, `S_ISREG` check, and `_get_fd_real_path` workspace containment check. |
| [executors/actentra_executors/sqlite.py](executors/actentra_executors/sqlite.py) | Fixed `ScopedSQLiteExecutor.__init__` so `/` -> `\` replacement applies only when `os.name == "nt"`, preventing POSIX `/tmp/app.db` from becoming relative `\tmp\app.db`. |
| [core/actentra_core/receipts.py](core/actentra_core/receipts.py) | Added `AND expires_at > ?` inside the `BEGIN IMMEDIATE` `UPDATE` in `resolve_pending_approval()` to close the TTL TOCTOU window. |
| [.github/workflows/ci.yml](.github/workflows/ci.yml) | Extended CI to a 3-OS matrix (`ubuntu-latest`, `macos-latest`, `windows-latest`) running `uv sync --extra dev`, `ruff`, `mypy`, `pytest -o addopts= -q -rs`, `uv build`, clean-venv wheel install, and CLI/SDK smoke tests outside the repo. |
| [tests/unit/test_posix_fs_security.py](tests/unit/test_posix_fs_security.py) | Added 7 tests covering traversal/mixed-separators/encoded paths, post-resolution & nested symlinks, verifier symlink-swap & false-success refutation, deterministic POSIX parent-move race, `create_parents` symlink race & FIFO non-blocking, and macOS `F_GETPATH` branch. |
| [tests/unit/test_cross_process_persistence.py](tests/unit/test_cross_process_persistence.py) | Added 4 tests covering 4-process `spawn` concurrent approval claim (`Barrier`-synchronized), cross-process TTL expiry & durable session quota enforcement, atomic `resolve_pending_approval` expiry, and SQLite POSIX path + authorizer security. |

---

## 4. CI Matrix & Actual Verification Results

Local environment check: `wsl.exe` has no installed Linux distribution, and neither `docker` nor `gh` CLI is installed locally. Therefore, **Windows 11 was executed locally**, while **Ubuntu and macOS CI runs are configured in `.github/workflows/ci.yml` and remain pending actual GitHub Actions execution** (cannot be marked as passed without running on those platforms).

| Verification | Windows (Local Sandboxed) | Ubuntu (`ubuntu-latest`) | macOS (`macos-latest`) |
|---|---|---|---|
| Full test suite | **424 passed, 14 skipped** (165.86s) | **Pending** (not executed locally; CI configured) | **Pending** (not executed locally; CI configured) |
| Ruff | **Passed** (`All checks passed!`) | **Pending** (CI configured) | **Pending** (CI configured) |
| Mypy | **Passed** (`43 source files`, 0 issues) | **Pending** (CI configured) | **Pending** (CI configured) |
| Filesystem traversal tests | **Passed** (`test_traversal_mixed_separators_and_encoded_paths`, `test_fs_executor.py`) | **Pending** (CI configured) | **Pending** (CI configured) |
| Symlink escape tests | **Skipped on Windows** (OS/sandbox symlink privilege; `test_reparse_escape_via_realpath` monkeypatch passed) | **Pending** (unprivileged symlinks enabled on Linux CI) | **Pending** (unprivileged symlinks enabled on macOS CI) |
| Symlink replacement/race tests | **Passed** (Win32 handle-locking race tests in `test_phase3_fs_race_confinement.py`; POSIX `dir_fd` tests skipped on `win32`) | **Pending** (CI configured) | **Pending** (CI configured) |
| Approval concurrency tests | **Passed** (4-process `spawn` barrier test + TTL + quota) | **Pending** (CI configured) | **Pending** (CI configured) |
| SQLite security tests | **Passed** (`test_sqlite_executor.py`, `test_sqlite_posix_path_and_authorizer_security`) | **Pending** (CI configured) | **Pending** (CI configured) |
| Wheel build/install | **Passed** (`0.1.0a1` wheel/sdist built & clean-venv verified) | **Pending** (CI configured) | **Pending** (CI configured) |
| CLI smoke tests | **Passed** (`test_release_packaging.py` + `test_golden_sdk_cli.py`) | **Pending** (CI configured) | **Pending** (CI configured) |

---

## 5. POSIX Filesystem Security Tests & Attack Scenarios

Implemented in [tests/unit/test_posix_fs_security.py](tests/unit/test_posix_fs_security.py) (alongside [test_posix_canonicalize.py](tests/unit/test_posix_canonicalize.py) and [test_phase3_fs_race_confinement.py](tests/unit/test_phase3_fs_race_confinement.py)):
- **Traversal & encodings:** `test_traversal_mixed_separators_and_encoded_paths` tests `../`, nested `a/b/../../../`, `..\`, external absolute paths, and `%2e%2e` literal handling; verifies external `secret.txt` remains untouched.
- **Symlink escapes (non-skipping on POSIX):** `test_symlink_escapes_post_resolution_and_nested` resolves `path:` before creating a nested directory symlink and direct file symlink; verifies `fs.read`, `fs.write`, and `fs.delete` fail closed with `ExecutorError` and external `protected.txt` is unchanged.
- **Verifier symlink swap & false success:** `test_verifier_rejects_symlink_swap` and `test_verifier_refutes_false_success_and_no_false_receipt` verify `WorkspaceFileVerifier` rejects symlinks and `Boundary.run` raises `PostconditionFailedError` without promoting unverified writes to success.
- **Deterministic parent-move race (POSIX):** `test_posix_deterministic_parent_move_race_aborts_before_replace` uses an `os.fsync` hook to move `ws/sub` outside `ws` while `p_fd` is open; verifies `_posix_verify_dir_fd` aborts before `os.replace` and external `victim.txt` is untouched.
- **`create_parents` symlink race & FIFO DoS (POSIX):** `test_posix_create_parents_symlink_race_and_fifo_nonblocking` verifies `create_parents=True` through a symlinked parent raises `ExecutorError` without creating external dirs, and `fs.read` on a FIFO fails immediately instead of hanging.
- **macOS `F_GETPATH`:** `test_macos_f_getpath_fd_resolution_branch` verifies the `sys.platform == "darwin"` `fcntl.F_GETPATH` branch in `_get_fd_real_path`.

---

## 6. Approval & SQLite Verification

Implemented in [tests/unit/test_cross_process_persistence.py](tests/unit/test_cross_process_persistence.py):
- `test_cross_process_concurrent_approval_claim_executes_once`: Spawns 4 independent `spawn` processes synchronized on `multiprocessing.Barrier(4)` calling `AppServices.execute_approved_crossing(cid)`. Verified **1** success, **3** rejections, target deleted once, and `verify_log(..., verify_envelopes=True).ok is True`.
- `test_cross_process_approval_ttl_and_quota_persistence`: Process 1 creates an `ASK` crossing (50 ms TTL) -> sleeps -> Process 2 attempts approval and fails closed with `status == "expired"`. Also verifies `budgets.max_actions: 2` persists across processes (`Process 2` blocked with `budget:max-actions-exceeded`).
- `test_resolve_pending_approval_enforces_expiry_atomically`: Verifies `resolve_pending_approval` rejects expired rows even when `cleanup_expired_approvals()` is mocked to a no-op.
- `test_sqlite_posix_path_and_authorizer_security`: Verifies `ScopedSQLiteExecutor` read-only mode, `ATTACH DATABASE`, `PRAGMA`, `INSERT`, and multi-statement rejection with `verify_log` integrity.

---

## 7. Windows Test Results & Skip Explanations

Command: `uv run --no-sync pytest -o addopts= -q -rs` -> **`424 passed, 14 skipped in 165.86s`**.
All 14 skips on Windows 11 (sandboxed):
- **7 loopback socket skips (`WinError 10013`):** `test_developer_usability.py:398`, `test_http_executor.py:185,247`, `test_phase3_remote_gateway_security.py:429,514,941`, `test_phase4_mtls_principal_binding.py:473`.
- **5 Windows OS/sandbox symlink or junction privilege skips:** `test_fs_executor.py:187,207`, `test_phase3_fs_race_confinement.py:301`, `test_posix_fs_security.py:65` (2 tests).
- **2 POSIX-only kernel API skips (`sys.platform == "win32"`):** `test_posix_fs_security.py:192` (`POSIX dir_fd / rename-while-open`), `test_posix_fs_security.py:233` (`POSIX O_NOFOLLOW / mkfifo`).

---

## 8. Security Findings Discovered & 9. Fixes + Regression Tests

| ID | Severity | Finding | Fix & Regression Test |
|---|---|---|---|
| **P2-01** | **Critical** | `_get_fd_real_path` returned `None` on macOS (`/proc/self/fd` absent), disabling live kernel-fd containment checks on macOS. | Implemented `fcntl.F_GETPATH` in `executors/actentra_executors/fs.py` (`_get_fd_real_path`). Regression test: `test_macos_f_getpath_fd_resolution_branch`. |
| **P2-02** | **High** | POSIX `p_fd` could be renamed outside `workspace_root` after `_posix_open_ancestors` and before `os.replace`/`os.unlink`; also `create_parents=True` `os.open` could leak raw `OSError`. | Added `_posix_verify_dir_fd` identity + live containment check before `os.replace`/`os.unlink` and wrapped `create_parents` `os.open` in `ExecutorError`. Regression tests: `test_posix_deterministic_parent_move_race_aborts_before_replace`, `test_posix_create_parents_symlink_race_and_fifo_nonblocking`. |
| **P2-03** | **High** | `WorkspaceFileVerifier._compute_file_digest` used symlink-following `Path.open("rb")`. | Replaced with explicit symlink check + `O_NOFOLLOW`/`O_NONBLOCK` fd open + `S_ISREG` + `_get_fd_real_path` containment check in `executors/actentra_executors/verifiers.py`. Regression test: `test_verifier_rejects_symlink_swap`. |
| **P2-04** | **Medium** | POSIX `fs.read` opened files without `O_NONBLOCK`, risking indefinite hang on FIFOs before `S_ISREG` check. | Added `O_NONBLOCK` to POSIX `fs.read` flags in `executors/actentra_executors/fs.py`. Regression test: `test_posix_create_parents_symlink_race_and_fifo_nonblocking`. |
| **P2-05** | **Critical** | `ScopedSQLiteExecutor.__init__` unconditionally replaced `/` with `\`, breaking absolute POSIX DB paths (`/tmp/app.db` -> `\tmp\app.db`). | Guarded replacement with `if os.name == "nt"` in `executors/actentra_executors/sqlite.py:274`. Regression test: `test_sqlite_posix_path_and_authorizer_security` (awaiting Linux/macOS CI execution). |
| **P2-06** | **Medium** | `resolve_pending_approval` checked TTL before `BEGIN IMMEDIATE` rather than inside the `UPDATE` predicate. | Added `AND expires_at > ?` inside `UPDATE` in `core/actentra_core/receipts.py:1765`. Regression test: `test_resolve_pending_approval_enforces_expiry_atomically`. |

---

## 10. Remaining Limitations & Unverified Guarantees

1. **Linux & macOS CI execution pending:** Neither WSL, Docker, nor `gh` CLI was available locally, and changes have not been pushed to GitHub. Actual `ubuntu-latest` and `macos-latest` execution of the extended `.github/workflows/ci.yml` matrix is **unverified** until pushed and run on GitHub Actions.
2. **POSIX `dir_fd` kernel nuances:** On Linux, `/proc/self/fd` resolution requires `/proc` mounted (standard on Linux runners). On macOS, `fcntl.F_GETPATH` resolves a path for an open vnode, and `os.replace` / `os.unlink` still rely on `p_fd` remaining inside `workspace_root` at the final check window (micro-race between `_posix_verify_dir_fd` and `renameat`/`unlinkat` is inherent to POSIX without a kernel `RESOLVE_BENEATH` `openat2` syscall for `renameat2`).
3. **Windows symlink tests:** 5 Windows symlink/junction tests remain skipped in this unprivileged/sandboxed Windows environment.

---

## 11. Updated Release-Readiness Assessment

- **Windows 11:** Ready for controlled local/alpha evaluation (`424 passed, 14 skipped` with documented sandbox/privilege skips; `ruff`, `mypy`, `0.1.0a1` wheel/sdist build, and clean-venv smoke checks all pass).
- **Linux & macOS / Phase 2 Gate:** **Blocked pending actual GitHub Actions `ubuntu-latest` and `macos-latest` CI runs** of `.github/workflows/ci.yml` (push branch/PR, verify all 3 OS matrix jobs pass with zero unexplained skips).
- **PyPI (`0.1.0a1`):** Do **not** tag or publish until Phase 2 changes are committed cleanly and the 3-OS CI matrix passes.
