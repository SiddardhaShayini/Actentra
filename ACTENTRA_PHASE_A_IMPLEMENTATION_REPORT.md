# Actentra — Phase A Security Remediation Implementation Report

**Branch:** `fix/phase-a-security-remediation`  
**Base Commit:** `c270a6d` (`docs(readme): update Linux/macOS test status to reflect CI test-matrix`)  
**Package Version:** `0.1.0a1` (unchanged; `actentra==0.1.0a1` on PyPI untouched)  
**Working Tree Status:** Uncommitted changes on `fix/phase-a-security-remediation` (not merged, not pushed).

---

## 1. Summary of Implemented Remediations

| Finding | Summary | Per-Finding Report |
|---|---|---|
| **F-08** | Unified recognized resource keys (`_PATH_ARG_KEYS`, `_URL_ARG_KEYS`, `_SQL_ARG_KEYS`, `_EXEC_ARG_KEYS`) across `FunctionCallAdapter`, `LangChainToolWrapper`, and `MCPStdioProxy`; failed closed (`ValueError` / `isError=True`) when security-sensitive tools lack a recognizable resource and no `resource_fn`/`tool_mapper` is provided; preserved `tool:<name>` for resource-independent tools. | [ACTENTRA_PHASE_A_F08_REPORT.md](file:///d:/Actentra/ACTENTRA_PHASE_A_F08_REPORT.md) |
| **F-05** | Updated `Boundary.execute()` to `verify_postcondition: bool | None = None`; when `None` and `boundary.verifier` is configured, mutating `path:` operations (`write`/`delete`) automatically enable `verify_postcondition=True` and `auto_default_postcondition=True` without applying `WorkspaceFileVerifier` to `read`, `tool:*`, `http*://`, or `sqlite:///` calls. | [ACTENTRA_PHASE_A_F05_REPORT.md](file:///d:/Actentra/ACTENTRA_PHASE_A_F05_REPORT.md) |
| **F-02** | Removed `crossings:approve`, `crossings:execute`, `crossings:claim`, `crossings:outcome`, and `system:admin` from `DEFAULT_LOOPBACK_SCOPES`; required `authenticated=True` in `CallerContext.is_trusted_operator` and `CallerContext.is_approver`; added explicit `allow_unauthenticated_loopback: bool = False` (`--unsafe-unauthenticated-loopback` in CLI) prohibited in `CONTROLLED_PILOT`, `EXTERNAL_PRODUCTION`, and non-loopback/remote modes; fixed `/v1/freeze` & `/v1/unfreeze` checks. | [ACTENTRA_PHASE_A_F02_REPORT.md](file:///d:/Actentra/ACTENTRA_PHASE_A_F02_REPORT.md) |

---

## 2. Files Changed

### Source Files
- [core/actentra_core/identity.py](file:///d:/Actentra/core/actentra_core/identity.py)
- [gateway/actentra_gateway/http_service.py](file:///d:/Actentra/gateway/actentra_gateway/http_service.py)
- [gateway/actentra_gateway/mcp_proxy.py](file:///d:/Actentra/gateway/actentra_gateway/mcp_proxy.py)
- [sdk/python/actentra/boundary.py](file:///d:/Actentra/sdk/python/actentra/boundary.py)
- [sdk/python/actentra/adapters/function_calling.py](file:///d:/Actentra/sdk/python/actentra/adapters/function_calling.py)
- [sdk/python/actentra/adapters/langchain.py](file:///d:/Actentra/sdk/python/actentra/adapters/langchain.py)
- [cli/actentra_cli/main.py](file:///d:/Actentra/cli/actentra_cli/main.py)

### Test Files
- [tests/unit/test_phase_a_security_remediations.py](file:///d:/Actentra/tests/unit/test_phase_a_security_remediations.py) (new: 14 adversarial regression tests covering F-08, F-05, and F-02)
- Updated `_dispatch_handler` mock fixtures to send authenticated Bearer tokens in:
  - [tests/unit/test_http_service.py](file:///d:/Actentra/tests/unit/test_http_service.py)
  - [tests/unit/test_causal_trace.py](file:///d:/Actentra/tests/unit/test_causal_trace.py)
  - [tests/unit/test_gateway_demo.py](file:///d:/Actentra/tests/unit/test_gateway_demo.py)
  - [tests/unit/test_gateway_postcondition_enforcement.py](file:///d:/Actentra/tests/unit/test_gateway_postcondition_enforcement.py)
  - [tests/unit/test_handoffs.py](file:///d:/Actentra/tests/unit/test_handoffs.py)
  - [tests/unit/test_observations.py](file:///d:/Actentra/tests/unit/test_observations.py)
  - [tests/unit/test_security_finding_05_external_outcomes.py](file:///d:/Actentra/tests/unit/test_security_finding_05_external_outcomes.py)

---

## 3. Validation Results

| Check | Command | Result |
|---|---|---|
| **Ruff Linter** | `.venv\Scripts\ruff.exe check core executors gateway sdk cli tests` | **Passed** (`All checks passed!`) |
| **Strict Mypy** | `.venv\Scripts\mypy.exe` | **Passed** (`Success: no issues found in 44 source files`) |
| **Complete Pytest Suite** | `.venv\Scripts\python.exe -m pytest -o addopts= -q -rs` | **470 passed, 9 skipped** in `248.15s` (`0` failures) |
| **Wheel & Sdist Build** | `uv build --offline --clear --out-dir dist-phase-a` | **Passed** (`actentra-0.1.0a1-py3-none-any.whl`, `actentra-0.1.0a1.tar.gz`) |
| **Isolated Wheel Install & Smoke** | `uv venv scratch_tmp\phase_a_venv` + `actentra.exe examples run ...` + F-08/F-05/F-02 probe | **Passed** (`minimal_file_write`, `minimal_blocked_action`, `real_agent_demo`, `F08_blocked=True`, `F05_refuted=True`, `F02_approve=False False`) |

### Skipped Tests (9)
- `1`: `tests/integration/test_live_ollama_adapters.py:30` (`httpx` not installed in `.venv`).
- `5`: Windows symlink/junction privilege skips (`test_fs_executor.py:191,211`, `test_phase3_fs_race_confinement.py:301`, `test_posix_fs_security.py:65`).
- `3`: POSIX-only `dir_fd` / `O_NOFOLLOW` / `mkfifo` tests (`test_posix_fs_security.py:150,226,267`).

---

## 4. Compatibility Changes & Unresolved Limitations

### Compatibility Changes
1. **Loopback HTTP Gateway Auth (F-02):** Unauthenticated requests to `127.0.0.1` no longer receive `crossings:approve`, `crossings:execute`, or `system:admin`. Local dev workflows that previously called `/approve` or `/execute` without a token must either pass `--token` / `ACTENTRA_GATEWAY_TOKEN` or explicitly opt in via `--unsafe-unauthenticated-loopback` (`LOCAL` mode only).
2. **Sensitive Tool Resource Extraction (F-08):** Security-sensitive tools (`fs.*`, `write_file`, `http.*`, `sql.*`, `shell.*`, or `delete`/`network`/`exec` verbs) without a recognized resource key and without a custom `resource_fn`/`tool_mapper` now fail closed instead of falling back to `tool:<name>` / `mcp:<name>`.
3. **Mutating `path:` Postconditions (F-05):** When a `verifier` is attached to `Boundary`, `Boundary.execute()`, `FunctionCallAdapter`, `LangChainToolWrapper`, and `MCPStdioProxy` now automatically verify mutating `path:` operations (`write`/`delete`) unless `verify_postcondition=False` is explicitly passed (and policy does not require it).

### Unresolved Limitations (Outside Phase A Scope)
- **F-06:** No remote/off-host `CheckpointAnchor` implementation exists in the package (`MemoryCheckpointAnchor` and `FileCheckpointAnchor` only).
- **F-07:** `SecretsBroker` persistent storage (`dpapi_store_path`) remains Windows-DPAPI-only.
- **Cross-Platform & External Audits:** Linux, macOS, Python 3.13, Windows symlink-enabled CI, `pip-audit`, and external penetration testing remain unverified locally.
- **Pre-existing Dirty File:** `examples/real_agent_demo/actentra_real_agent_demo.ipynb` had pre-existing unstaged edits and was left untouched.
