# Actentra Phase A — F-05 Remediation Report

**Finding:** F-05 — Postcondition Verification Defaults  
**Branch:** `fix/phase-a-security-remediation`  
**Status:** Remediated & Verified

## 1. Root Cause
`Boundary.execute()` (`sdk/python/actentra/boundary.py`) defaulted `verify_postcondition=False` without `auto_default_postcondition=True`. Because `FunctionCallAdapter.execute_call`, `LangChainToolWrapper.invoke`, and `MCPStdioProxy.handle_message` all call `Boundary.execute(..., raise_on_postcondition_failure=True)` without passing `verify_postcondition=True`, mutating `path:` operations were **not** verified by an attached `WorkspaceFileVerifier` unless the policy rule explicitly set `require_postcondition: true`.

## 2. Changes Implemented
- **[boundary.py](file:///d:/Actentra/sdk/python/actentra/boundary.py):**
  - Updated `Boundary.execute()` signature to `verify_postcondition: bool | None = None`.
  - When `verify_postcondition is None`, `self._verifier is not None`, `verb` is `"write"` or `"delete"`, and `resource` starts with `"path:"`, `Boundary.execute()` automatically enables `verify_postcondition=True` and `auto_default_postcondition=True`.
  - Non-mutating (`read`), compute (`tool:*`), HTTP (`http*://`), and SQLite (`sqlite:///`) operations are not sent to `WorkspaceFileVerifier` unless explicitly requested.
  - When `self._verifier is None` and `verify_postcondition is None`, existing behavior is preserved (no spurious failures unless policy or caller explicitly requires postconditions).

## 3. Validation
- Added adversarial regression tests in [test_phase_a_security_remediations.py](file:///d:/Actentra/tests/unit/test_phase_a_security_remediations.py) (`test_f05_*`):
  - Verified lying `write_file` and lying `delete_file` are refuted and propagate errors (`is_error=True` / `PostconditionFailedError` / `isError=True`) across `FunctionCallAdapter`, `LangChainToolWrapper`, and `MCPStdioProxy` even when the policy rule omits `require_postcondition: true`.
  - Verified `read`, `calculate`, `http_get`, and `verifier=None` calls continue to behave safely without regressions.
- Verified in isolated clean-venv wheel install (`F05_refuted= True`).
