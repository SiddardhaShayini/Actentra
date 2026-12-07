# Actentra Phase 1 — Security Hardening Report

**Branch:** `security/phase1-execution-truth-hardening`  
**Base Commit:** `683d3a1` (`chore: restore bundled ACTENTRA_SECURITY_MODEL.md and ACTENTRA_RELEASE_READINESS_REPORT.md to root`)  
**Package Version:** `actentra==0.1.0a1`  
**Date:** 2026-12-07

---

## 1. Executive Summary

Phase 1 hardened Actentra's existing execution boundary, HTTP executor, adapters, approval context binding, and identity enforcement against the P0, P1, and P2 security and execution-integrity weaknesses identified in `.actentra-local/reports/ACTENTRA_VISION_IMPLEMENTATION_AUDIT.md` and the Phase 0 architecture specifications.

All five Phase 1 workstreams are **implemented and tested**:
- **P0 — Execution claim fail-closed:** `AppServices._dispatch_and_record()` and `Boundary._execute_internal()` block execution before dispatch if `issue_execution_claim()` fails or returns an invalid/expired claim.
- **P1 — Correct execution outcome semantics:** `ScopedHTTPExecutor` distinguishes 2xx (`ok=True`, `outcome_status="success"`), 4xx/5xx (`ok=False`, `outcome_status="failure"`), pre-dispatch connection failures (`ExecutorError` -> `failure`), and post-send transport timeouts/incomplete responses (`IndeterminateOutcomeError` -> `unknown` + `reconciliation_required`).
- **P1 — Strict malformed-argument rejection:** `FunctionCallAdapter.execute_call()` and `MCPStdioProxy.handle_message()` reject missing, `null`, empty-string, list, numeric, boolean, and malformed JSON arguments fail-closed without coercing to `{}`.
- **P2 — Approval authorization-context integrity:** Added versioned `compute_approval_context_hash()` binding `canonical_hash`, `provenance`, `max_taint`, `intent`, and `policy_version` across `Boundary` in-memory grants and `ReceiptStore` `pending_approvals` (with backwards-compatible SQLite migration).
- **P2 — Identity and caller-context enforcement:** `Boundary` and `AppServices` enforce authenticated `CallerContext` under `SecurityProfile.CONTROLLED_PILOT` and `SecurityProfile.EXTERNAL_PRODUCTION`, while preserving documented `LOCAL_DEV` local-embedding ergonomics.

---

## 2. Initial Repository State and Branch

- **Initial Branch:** `fix/f08-resource-target-integrity` at `683d3a1`
- **Dedicated Phase 1 Branch:** `security/phase1-execution-truth-hardening` (`main` untouched)
- **Pre-existing Unrelated Modification Preserved:** `examples/real_agent_demo/actentra_real_agent_demo.ipynb` (left unstaged and unmodified)
- **Phase 0 Deliverables Verified Present:**
  - `ACTENTRA_TARGET_ARCHITECTURE.md`
  - `ACTENTRA_TRUST_BOUNDARIES.md`
  - `ACTENTRA_ADAPTER_CONTRACT.md`
  - `ACTENTRA_ISOLATION_DESIGN.md`
  - `ACTENTRA_PHASE_ROADMAP.md`
- **Initial Baseline:** `pytest` `490 passed, 9 skipped`; `ruff check .` passed; `mypy` passed (`0` issues in 44 files).

---

## 3. Exact Source Files Inspected

- `core/actentra_core/envelope.py`
- `core/actentra_core/receipts.py`
- `core/actentra_core/lifecycle.py`
- `core/actentra_core/claims.py`
- `core/actentra_core/identity.py`
- `core/actentra_core/checkpoints.py`
- `core/actentra_core/policy.py`
- `core/actentra_core/verdict.py`
- `core/actentra_core/__init__.py`
- `sdk/python/actentra/boundary.py`
- `sdk/python/actentra/adapters/function_calling.py`
- `gateway/actentra_gateway/services.py`
- `gateway/actentra_gateway/mcp_proxy.py`
- `gateway/actentra_gateway/http_service.py`
- `executors/actentra_executors/fs.py`
- `executors/actentra_executors/http.py`
- `executors/actentra_executors/__init__.py`

---

## 4. Original Findings and Source Evidence

| ID | Finding | Original Source Evidence |
|---|---|---|
| **P0** | Gateway swallows `issue_execution_claim()` exceptions, sets `claim = None`, and dispatches executor anyway. | `gateway/actentra_gateway/services.py#L836-L860` |
| **P1-A** | `ScopedHTTPExecutor.execute()` returns an ordinary dict on HTTP 4xx/5xx, causing `Boundary`/`AppServices` to record `status="success"`; timeouts raise `ExecutorError` recorded as `failure` even when remote state may have mutated. | `executors/actentra_executors/http.py#L586-L611`, `services.py#L918-L945`, `boundary.py#L1415-L1453` |
| **P1-B** | `FunctionCallAdapter.execute_call()` coerces non-str/non-dict `arguments` to `{}` and empty string `""` to `{}`; `MCPStdioProxy.handle_message()` coerces falsy `arguments` (`None`, `[]`, `""`, `0`, `False`) via `params.get("arguments") or {}`. | `sdk/python/actentra/adapters/function_calling.py#L516-L525`, `gateway/actentra_gateway/mcp_proxy.py#L176` |
| **P2-A** | `compute_action_hash()` excludes `provenance`, `intent`, and `policy_version`; `_execute_approved_crossing_locked()` read `raw_env.get("user_goal")` instead of `raw_env["intent"]`. | `core/actentra_core/envelope.py#L155-L169`, `sdk/python/actentra/boundary.py#L593-L626`, `gateway/actentra_gateway/services.py#L1531` |
| **P2-B** | `Boundary` and `AppServices` accepted `caller_context=None` even when configured with `CONTROLLED_PILOT` / `EXTERNAL_PRODUCTION`; `AppServices.export_audit_bundle()` omitted `caller_context` when calling `get_policy_yaml()`. | `sdk/python/actentra/boundary.py#L882-L904`, `gateway/actentra_gateway/services.py#L241-L256`, `services.py#L2734` |

---

## 5. Root Cause

1. **P0:** A backwards-compatibility fallback (`claim = None`) masked `ExecutionClaimError` and DB errors during claim issuance, and `_submit_crossing_locked()` treated any `ActionBlockedError` from `_dispatch_and_record()` as `executed=True`.
2. **P1-A:** `ScopedHTTPExecutor` returned 4xx/5xx dictionaries without an explicit failure signal, and `Boundary`/`AppServices` lacked an indeterminate-outcome exception/state path for post-send network timeouts and incomplete HTTP reads.
3. **P1-B:** Permissive fallback branches (`else: args = {}` and `or {}`) normalized malformed inputs into valid empty-object tool calls before policy evaluation.
4. **P2-A:** `compute_action_hash()` only hashed action identity; approvals did not bind security-relevant authorization context (`provenance`, `max_taint`, `intent`, `policy_version`).
5. **P2-B:** `Boundary` had no `SecurityProfile` awareness, and `AppServices._require_scope_or_operator()` returned `None` unconditionally when `caller_context is None`.

---

## 6. Implemented Changes

- **`executors/actentra_executors/http.py` & `__init__.py`:**
  - Added `IndeterminateOutcomeError(ExecutorError)` (`is_indeterminate_outcome = True`, `outcome_status = "unknown"`) and `HTTPResponseError(ExecutorError)`.
  - Updated `ScopedHTTPExecutor.execute()` to include `"ok": bool` and `"outcome_status": "success" | "failure"` (plus `"http_error": True` for `status_code >= 400`), raise `IndeterminateOutcomeError` on `TimeoutError`, `http.client.HTTPException`, `ConnectionResetError`, `BrokenPipeError`, `ssl.SSLError`, or `URLError` wrapping those reasons, and raise `ExecutorError` on pre-dispatch `ConnectionRefusedError` / `socket.gaierror`.
- **`gateway/actentra_gateway/services.py` & `sdk/python/actentra/boundary.py`:**
  - Removed `claim = None` fallback; validate returned `ExecutionClaim` (`status == "issued"`, matching `crossing_id` and `canonical_hash`, not expired); on failure, record `failure` outcome (`reason="execution_claim_failed"`), transition lifecycle to `failed`, finalize idempotency key, and raise `ActionBlockedError(rule_id="kernel:claim-issuance-failed")` without invoking the executor.
  - Updated `_submit_crossing_locked()` and `_execute_approved_crossing_locked()` to report `executed=False, status="blocked"` on pre-dispatch blocks (`kernel:claim-issuance-failed`, `kernel:hash-mismatch`, `kernel:postcondition-invalid`).
  - Handled `is_indeterminate_outcome` exceptions by recording `status="unknown"`, `evidence_status="unknown"`, transitioning lifecycle to `"unknown"`, and finalizing idempotency keys as `"reconciliation_required"`.
  - Handled HTTP `outcome_status == "failure"` / `http_error == True` responses by recording `status="failure"` (`reason="http_error_response"`) and transitioning lifecycle to `"failed"` (never `success`).
  - Enforced authenticated `CallerContext` in `Boundary` and `AppServices` when `security_profile` is `CONTROLLED_PILOT` or `EXTERNAL_PRODUCTION`, and forwarded `caller_context` in `AppServices.export_audit_bundle()`.
- **`sdk/python/actentra/adapters/function_calling.py` & `gateway/actentra_gateway/mcp_proxy.py`:**
  - Rejected non-dict `tool_call`, missing/empty tool names, missing `arguments`, empty-string `""` arguments, non-object JSON strings, `None`, lists, numbers, and booleans fail-closed before policy evaluation.
  - Enforced `msg` is a `dict` with `jsonrpc == "2.0"` and non-empty string `method`, and rejected missing or non-dict `params["arguments"]` in `MCPStdioProxy.handle_message()`.
- **`core/actentra_core/envelope.py`, `__init__.py`, & `receipts.py`:**
  - Added `compute_approval_context_hash()` (version `"1"`), binding `canonical_hash`, `provenance`, `max_taint`, `intent`, and `policy_version` while intentionally excluding descriptive `framework`/`model` labels.
  - Added `approval_context_hash` column migration to `pending_approvals` and `PendingApprovalRecord`, populated in `add_pending_approval()`, and verified in `Boundary._has_valid_approval()` (using atomic `claim_approval_for_execution()`) and `AppServices._execute_approved_crossing_locked()`.

---

## 7. Security Reasoning

- **Fail-closed claim gate:** An action without a durable, valid `ExecutionClaim` cannot be tracked or reconciled; blocking dispatch prevents unrecorded execution.
- **Outcome truthfulness:** Equating HTTP 4xx/5xx with `success` or post-send timeouts with `failure` causes unsafe downstream automation and duplicate non-idempotent retries. Mapping timeouts to `unknown` + `reconciliation_required` enforces `ReconciliationRequiredError` on retry.
- **Strict argument validation:** Coercing `[]`, `""`, `None`, or `False` to `{}` can turn a malformed call into an authorized zero-argument tool invocation.
- **Approval context integrity:** Binding `provenance`, `max_taint`, `intent`, and `policy_version` prevents replaying an approval granted under `trusted` provenance or benign intent into an `untrusted` or altered context, without breaking `v1` `canonical_hash` receipt verification.
- **Profile-based identity enforcement:** Requiring authenticated `CallerContext` in `CONTROLLED_PILOT` and `EXTERNAL_PRODUCTION` prevents silent anonymous fallback in production configurations while preserving `LOCAL_DEV` usability.

---

## 8. Before / After Behavior

| Scenario | Before Phase 1 | After Phase 1 |
|---|---|---|
| `issue_execution_claim()` raises | Swallowed; `claim=None`; executor runs | Executor never called; `ActionBlockedError` (`kernel:claim-issuance-failed`); `executed=False`, `status="blocked"` |
| HTTP 400 / 500 | Recorded as `status="success"` | Recorded as `status="failure"` (`reason="http_error_response"`); redacted dict still returned to caller |
| HTTP timeout / `IncompleteRead` | Recorded as `status="failure"` | Raises `IndeterminateOutcomeError`; recorded as `status="unknown"`; idempotency=`reconciliation_required` |
| `FunctionCallAdapter` `arguments: [] / "" / null / 123` | Coerced to `{}` | Rejected fail-closed (`is_error=True`) before policy |
| `MCPStdioProxy` `arguments: [] / "" / null / false` | Coerced to `{}` | Rejected fail-closed (`-32602`) without forwarding |
| Approval replayed with changed `provenance` or `intent` | Allowed if `canonical_hash` matched | Rejected (`approval_context_hash` mismatch) |
| `CONTROLLED_PILOT`/`EXTERNAL_PRODUCTION` with `caller_context=None` | Silently allowed | Rejected (`identity:unauthenticated-caller` / `IdentitySecurityError`) |

---

## 9. New Tests and Results

Added `tests/unit/test_phase1_security_hardening.py` (**11 tests, all passing**):
1. `test_p0_claim_issuance_succeeds_and_executes` — Passed
2. `test_p0_claim_issuance_exception_blocks_executor_and_records_blocked` — Passed
3. `test_p0_invalid_or_expired_claim_blocks_execution` — Passed
4. `test_p0_claim_cannot_be_reused` — Passed
5. `test_p1_http_2xx_4xx_5xx_timeout_and_receipts` — Passed
6. `test_p1_http_connection_refused_vs_malformed_response` — Passed
7. `test_p1_postcondition_outcomes_pass_fail_unverifiable` — Passed
8. `test_p1_function_call_adapter_rejects_malformed_arguments` — Passed
9. `test_p1_mcp_proxy_rejects_malformed_arguments` — Passed
10. `test_p2_approval_context_binding_and_concurrent_consumption` — Passed
11. `test_p2_identity_enforcement_by_security_profile` — Passed

---

## 10. Full Validation Results

| Check | Command | Result | Comparison to Baseline |
|---|---|---|---|
| **Full Test Suite** | `.\.venv\Scripts\pytest.exe` | **501 passed, 9 skipped** (284.43s) | Baseline: 490 passed, 9 skipped (+11 new tests, 0 failures, 0 new skips) |
| **Ruff Lint** | `.\.venv\Scripts\ruff.exe check .` | **All checks passed** | Matches baseline |
| **Mypy Strict** | `.\.venv\Scripts\mypy.exe` | **0 issues in 44 source files** | Matches baseline |
| **Package Build** | `uv build --offline --out-dir dist-phase1` | **Built `.whl` and `.tar.gz`** | Verified offline |
| **Isolated Wheel Import** | `uv run --offline --isolated --no-project --with dist-phase1\actentra-0.1.0a1-py3-none-any.whl python -c "..."` | **`ISOLATED_IMPORT_OK 0.1.0a1 True True`** | Verified |

---

## 11. Compatibility Impact & 12. API / Receipt Schema Changes

- **SQLite Schema:** Added nullable `approval_context_hash TEXT` column to `pending_approvals` via `ALTER TABLE` migration. Existing `receipts` table `CHECK (status IN ('success', 'failure', 'unknown'))` was preserved untouched for full backwards compatibility.
- **Breaking Security Fix:** `AppServices` and `Boundary` configured with `SecurityProfile.CONTROLLED_PILOT` or `SecurityProfile.EXTERNAL_PRODUCTION` now require an authenticated `CallerContext` (`tests/unit/test_phase5_production_trust_anchoring.py` was updated in two audit tests to pass `make_local_caller_context("operator")`).
- **Adapter Strictness:** Callers previously relying on `FunctionCallAdapter` or `MCPStdioProxy` silently coercing missing/`null`/`""`/`[]` arguments to `{}` must now pass explicit `{}` or `"{}"`.

---

## 13. Migration Requirements

- Existing `receipts.db` files migrate automatically on `ReceiptStore(...)` initialization (`ALTER TABLE pending_approvals ADD COLUMN approval_context_hash TEXT`).
- Deployments using `CONTROLLED_PILOT` or `EXTERNAL_PRODUCTION` must pass an authenticated `CallerContext` to `Boundary` / `AppServices`.

---

## 14. Known Limitations & 15. Unresolved Security Findings

- **In-Process Mode A:** `Boundary` remains an in-process Python mediation library; same-process Python code can bypass it or construct `CallerContext` objects (addressed by Mode B Isolated Gateway in Phase 3).
- **MCP JSON Schema Argument Validation:** `MCPStdioProxy` pins `tools/list` digests and enforces `arguments` is a `dict`, but does not yet validate individual argument fields against full JSON Schema (deferred to Phase 2 per `ACTENTRA_PHASE_ROADMAP.md`).
- **MCP Subprocess Isolation:** `serve_stdio()` still spawns downstream MCP servers without an OS sandbox (deferred to Phase 3).

---

## 16. Exact Commits and Changed Files

*(Recorded on branch `security/phase1-execution-truth-hardening` after final commit.)*

Changed / added files:
- `core/actentra_core/__init__.py`
- `core/actentra_core/envelope.py`
- `core/actentra_core/receipts.py`
- `executors/actentra_executors/__init__.py`
- `executors/actentra_executors/http.py`
- `gateway/actentra_gateway/mcp_proxy.py`
- `gateway/actentra_gateway/services.py`
- `sdk/python/actentra/adapters/function_calling.py`
- `sdk/python/actentra/boundary.py`
- `tests/unit/test_phase5_production_trust_anchoring.py`
- `tests/unit/test_phase1_security_hardening.py`
- `ACTENTRA_PHASE1_HARDENING_REPORT.md`

---

## 17. Phase 1 Acceptance-Criteria Checklist

- [x] Execution is blocked if mandatory claim issuance fails. (**Implemented and tested**)
- [x] HTTP error responses are not reported as successful operations. (**Implemented and tested**)
- [x] Indeterminate remote outcomes are not falsely recorded as definitive failures or successes. (**Implemented and tested**)
- [x] Malformed FunctionCall arguments are rejected. (**Implemented and tested**)
- [x] Malformed MCP tool-call arguments are rejected. (**Implemented and tested**)
- [x] Approval validity is bound to the defined authorization context. (**Implemented and tested**)
- [x] Identity requirements are explicit and enforced for the applicable security profiles. (**Implemented and tested**)
- [x] Existing security protections have not regressed. (**Implemented and tested**)
- [x] Regression tests cover every implemented fix. (**Implemented and tested**)
- [x] Full validation results are documented accurately. (**Verified**)
- [x] `ACTENTRA_PHASE1_HARDENING_REPORT.md` is complete. (**Verified**)
- [x] `main` remains untouched and unmerged. (**Verified**)

---

## 18. Recommended Next Step for Phase 2

Proceed to Phase 2 (`ACTENTRA_PHASE_ROADMAP.md`): formalize `AdapterContract v1`, add `AnthropicToolAdapter` (`tool_use`/`tool_result`), enforce full JSON Schema validation on MCP `tools/call`, and add MCP Streamable HTTP/SSE support.
