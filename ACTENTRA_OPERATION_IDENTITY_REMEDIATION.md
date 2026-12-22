# Actentra Security Remediation — Stage 1: Canonical Operation Identity

**Repository:** `https://github.com/SiddardhaShayini/Actentra`  
**Branch:** `security/fix-canonical-operation-identity`  
**Baseline `main` Commit:** `d34c266088ed55d0300d4ea5fef13e03df06d28a` (`d34c266`)  
**Severity:** **P0 (Critical)**  

---

## 1. Root Cause

Previously, Actentra accepted caller-supplied `verb` values independently of `tool` and executor registration metadata:
1. `build_envelope()` in [`core/actentra_core/envelope.py`](file:///d:/Actentra/core/actentra_core/envelope.py) only checked that `verb in _VALID_VERBS`, without validating consistency with canonical `tool` or HTTP `params["method"]`.
2. `Boundary.register_executor()` ([`sdk/python/actentra/boundary.py`](file:///d:/Actentra/sdk/python/actentra/boundary.py)) and `ExecutorRegistry.register()` ([`gateway/actentra_gateway/services.py`](file:///d:/Actentra/gateway/actentra_gateway/services.py)) stored no operation/verb metadata for registered executors.
3. `PolicyEngine.evaluate()` (including the `frozen` kill switch permitting `verb == "read"`) evaluated `envelope.action.verb`, while `LocalFSExecutor.execute()`, `ScopedSQLiteExecutor.execute()`, and `ScopedHTTPExecutor.execute()` dispatched by `tool` / SQL / HTTP `method` without verifying `envelope.action.verb`.

---

## 2. Attack Reproduction

A caller with a frozen `Boundary` (`boundary.freeze()`) and registered filesystem executor (`boundary.register_fs(workspace)`) could invoke:

```python
boundary.run(
    tool="fs.write",
    verb="read",
    resource=f"path:{target}",
    params={"path": str(target), "content": "exploit"},
)
```

`PolicyEngine.evaluate()` saw `verb="read"` (permitting execution under both `allow` read rules and `freeze()`), while `LocalFSExecutor.execute()` dispatched on `tool="fs.write"` and wrote `target` to disk.

---

## 3. Security Invariant Introduced

**Canonical Operation Identity Invariant:** The `verb` evaluated by `PolicyEngine` must match the canonical operation identity of the `tool`, any registered `allowed_verbs` metadata, and the actual payload operation (`params["method"]` for HTTP, `_infer_verb(sql)` for SQLite). Inconsistent `(tool, verb)` combinations fail closed before policy evaluation, lifecycle mutation, or executor dispatch.

---

## 4. Implementation Details

1. **Canonical Tool-to-Verb Validation ([`core/actentra_core/envelope.py`](file:///d:/Actentra/core/actentra_core/envelope.py)):**
   - Added `CANONICAL_TOOL_VERBS` covering `fs.*`, file/command aliases (`write_file`, `delete_file`, `read_file`, `list_dir`, `run_command`, `execute_command`), `http.*`, `exec.run`, `shell.*`, and admin operations (`policy.activate`, `policy.rollback`, `tenant.create`).
   - Added `normalize_allowed_verbs()` (rejects empty or invalid verb sets fail-closed) and `validate_operation_identity()` (checks `registered_verbs`, `CANONICAL_TOOL_VERBS`, and HTTP `params["method"]` against `verb`).
   - Called `validate_operation_identity()` inside `build_envelope()` so every SDK, adapter, and gateway route enforces canonical operation identity.
2. **SDK & Gateway Registration Metadata ([`sdk/python/actentra/boundary.py`](file:///d:/Actentra/sdk/python/actentra/boundary.py), [`gateway/actentra_gateway/services.py`](file:///d:/Actentra/gateway/actentra_gateway/services.py)):**
   - Added `allowed_verbs` parameter and `_executor_verbs` tracking to `Boundary.register_executor()` and `ExecutorRegistry.register()`.
   - Bound explicit `allowed_verbs` in `register_fs()`, `register_sqlite()`, and `register_http()`.
   - Enforced `validate_operation_identity(..., registered_verbs=...)` in `Boundary._execute_internal()` and `AppServices.submit_crossing()` (returning `code="invalid_operation_identity"`).
3. **Executor Defense-in-Depth ([`fs.py`](file:///d:/Actentra/executors/actentra_executors/fs.py), [`sqlite.py`](file:///d:/Actentra/executors/actentra_executors/sqlite.py), [`http.py`](file:///d:/Actentra/executors/actentra_executors/http.py)):**
   - `LocalFSExecutor.execute()`: verifies `envelope.action.verb` matches `fs.list`/`fs.read` (`"read"`), `fs.write` (`"write"`), and `fs.delete` (`"delete"`).
   - `ScopedSQLiteExecutor.execute()`: verifies `envelope.action.verb` matches `_infer_verb(sql)` (after `read_only` enforcement).
   - `ScopedHTTPExecutor.execute()`: rejects `POST`/`PUT`/`PATCH`/`DELETE` under `verb="read"` before DNS resolution.

---

## 5. Regression Tests

Added [`tests/security/test_canonical_operation_identity.py`](file:///d:/Actentra/tests/security/test_canonical_operation_identity.py) (`9` tests):
- `test_exploit_reproduction_fs_write_with_verb_read_blocked_even_when_frozen`
- `test_fs_delete_with_verb_read_and_fs_read_with_verb_write_blocked`
- `test_exec_admin_and_custom_registered_operations_reject_misleading_verb`
- `test_malformed_or_empty_registered_verb_metadata_fails_closed`
- `test_aliases_and_http_method_operation_identity`
- `test_gateway_submit_crossing_enforces_registered_operation_identity`
- `test_adapters_enforce_canonical_operation_identity`
- `test_executors_defense_in_depth_reject_mismatched_envelope_verb`
- `test_legitimate_read_operations_preserved_even_when_frozen`

Updated two existing tests that previously constructed synthetic mismatched `(tool, verb)` pairs:
- [`tests/property/test_properties.py`](file:///d:/Actentra/tests/property/test_properties.py): paired canonical `(tool, verb)` tuples in `test_policy_evaluation_is_deterministic`.
- [`tests/unit/test_dry_run_and_taint.py`](file:///d:/Actentra/tests/unit/test_dry_run_and_taint.py): used `tool="http.get", verb="read"` in `test_session_taint_propagation`.

---

## 6. Validation Results

| Command | Result |
|---|---|
| `.\.venv\Scripts\python.exe -m pytest tests/security/test_canonical_operation_identity.py -v` | **9 passed in 1.13s** |
| `.\.venv\Scripts\python.exe -m ruff check core executors gateway sdk cli tests setup.py` | **All checks passed!** |
| `.\.venv\Scripts\python.exe -m mypy` | **Success: no issues found in 63 source files** |
| `.\.venv\Scripts\python.exe -m pytest -o addopts= -q -rs` | **665 passed, 14 skipped, 1 failed** (`test_receipt_store_append_and_query_latency` 22.98 ms vs 20.0 ms disk-jitter threshold) |
| `.\.venv\Scripts\python.exe -m pytest tests/perf/test_resource_budget.py -v` | **3 passed in 3.34s** (standalone) |
| `uv build --offline --clear --out-dir dist-opid` + clean-venv `actentra examples run minimal_file_write` & `minimal_blocked_action` | **Passed** (`actentra 0.1.0a1`) |

---

## 7. Compatibility Impact

- **Breaking for misconfigured callers:** Callers passing a misleading `verb` for a canonical tool (e.g., `tool="fs.write", verb="read"` or `tool="http.post", verb="read"`) now receive `EnvelopeError` (or `code="invalid_operation_identity"` in `AppServices.submit_crossing`).
- **Backwards-compatible for custom tools:** Custom `register_executor("my.tool", fn)` without `allowed_verbs` continues to work for non-canonical tool names; passing `allowed_verbs=(...)` is recommended to bind custom tools to explicit verbs.

---

## 8. Remaining Limitations

- Custom non-canonical tools registered without `allowed_verbs` and invoked with an arbitrary custom `fn=` cannot have their semantic operation inferred automatically; operators should supply `allowed_verbs` on `register_executor()` / `ExecutorRegistry.register()` for all custom mutating tools.
- Other findings documented in [`ACTENTRA_FINDINGS_VERIFICATION_REPORT.md`](file:///d:/Actentra/ACTENTRA_FINDINGS_VERIFICATION_REPORT.md) (e.g., no-context taint clearing, completed idempotency cache under freeze, empty audit bundle verification, and delegated-agent widening) are intentionally out of scope for this branch and should be addressed in subsequent remediation stages.
