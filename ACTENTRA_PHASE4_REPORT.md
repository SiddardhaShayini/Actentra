# Actentra Phase 4: Developer Experience Report

**Date:** 2026-11-30  
**Branch:** `feature/phase4-developer-experience`  
**Target Branch:** `release/phase1-phase2-integrity`  
**Platform Verified:** Windows 11 (`amd64`), Python `3.12.12`, `uv`  

---

## 1. Summary of Changes

1. **Structured Diagnostics & Error Codes (`core/actentra_core/diagnostics.py`, `sdk/python/actentra/boundary.py`, `sdk/python/actentra/__init__.py`):**
   - Added `DiagnosticCategory` (`policy_decision`, `policy_validation`, `approval`, `postcondition`, `executor`, `canonicalization`, `identity`, `warrant`, `receipt_integrity`, `mcp`, `infrastructure`) and `DiagnosticInfo` (`error_code`, `category`, `component`, `summary`, `why`, `next_step`, `.to_dict()`).
   - Enriched `ActentraError`, `ActionBlockedError`, and `PostconditionFailedError` with `.error_code`, `.diagnostic`, and `.to_diagnostic()`, while preserving all existing message prefixes and exception attributes.
   - Added actionable next steps for `ACTENTRA_APPROVAL_REQUIRED` (`grant_approval(canonical_hash=...)`, `approval_callback`, `actentra approvals resolve`), `ACTENTRA_POLICY_DEFAULT_DENY` (`actentra dry-run`), `ACTENTRA_RATE_LIMIT_EXCEEDED`, `ACTENTRA_BUDGET_EXCEEDED`, `ACTENTRA_POLICY_HOLD`, `ACTENTRA_POLICY_DENIED`, `ACTENTRA_POSTCONDITION_REFUTED`, and `ACTENTRA_POSTCONDITION_UNKNOWN`.

2. **Policy Schema & Configuration Validation (`spec/policy.v1.schema.json`, `core/actentra_core/budgets.py`, `core/actentra_core/policy.py`):**
   - Reconciled `spec/policy.v1.schema.json` additively to support `limits[].scope: "principal"` and top-level `budgets` (`max_actions`, `max_external_calls`, `max_write_bytes`, `principal_max_actions`, `principal_max_external_calls`, `principal_max_write_bytes`, `on_exceeded`), matching `core/actentra_core/policy.py` and `budgets.py`.
   - Hardened `SessionBudgetConfig.from_dict()` to reject unknown keys, invalid `on_exceeded` values, and non-positive integers with `PolicyValidationError` instead of silently falling back to `Verdict.ASK`.
   - Added load-time validation in `policy.py` for empty `path:` patterns and `..` traversal segments in `rules[].match.resource`, plus `Allowed keys: [...]` hints in `_reject_unknown_keys`.

3. **Executor, MCP & CLI Diagnostics (`executors/actentra_executors/sqlite.py`, `gateway/actentra_gateway/mcp_proxy.py`, `cli/actentra_cli/main.py`):**
   - `ScopedSQLiteExecutor` now reports `Supported tool: sql.execute.` on unsupported tool calls.
   - `MCPStdioProxy` attaches `_meta.actentra_diagnostic` to blocked `tools/call` responses (`ActionBlockedError` and `mcp:tool-definition-changed`) while preserving `isError: True` and `content[0]["text"]`.
   - Added `--json` structured diagnostic output to `actentra policy check` and `actentra dry-run`, handled `CanonicalizationError` / `EnvelopeError` / invalid `--params` JSON cleanly in `dry-run`, and added recovery next steps on `actentra verify-log` failures.

4. **Documentation (`docs/guides/troubleshooting.md`, `docs/reference/policy-reference.md`):**
   - Documented `ACTENTRA_*` error codes, `.to_diagnostic()`, and `budgets` / `principal` rate limit configuration.

---

## 2. Tests Executed & Results

| Check / Suite | Result |
|---|---|
| `uv run ruff check core executors gateway sdk cli tests examples setup.py` | Passed (`All checks passed!`) |
| `uv run mypy` | Passed (`Success: no issues found in 44 source files`) |
| `uv run pytest -o addopts= -q tests/unit/test_phase4_diagnostics.py tests/unit/test_policy.py` | Passed (`18 passed in 1.53s`) |
| `uv run pytest -o addopts= -q` (full suite) | Passed (`442 passed, 15 skipped in 168.53s`) |

*(Skipped tests are the same environment-gated tests on Windows sandbox: loopback `WinError 10013`, OS symlink/junction privilege, and 4 POSIX-only `dir_fd`/`O_NOFOLLOW` tests.)*

---

## 3. Known Limitations & Remaining Problems

- GitHub Actions 3-OS CI (`ubuntu-latest`, `macos-latest`, `windows-latest`) runs upon pushing the branch / opening the PR against `main`; this report records local Windows 11 verification prior to push.
- `ExecutorError` messages in `fs.py` and `http.py` were inspected and left unchanged where already explicit.

---

## 4. Changed & Added Files

Modified:
- `spec/policy.v1.schema.json`
- `core/actentra_core/budgets.py`
- `core/actentra_core/policy.py`
- `sdk/python/actentra/boundary.py`
- `sdk/python/actentra/__init__.py`
- `executors/actentra_executors/sqlite.py`
- `gateway/actentra_gateway/mcp_proxy.py`
- `cli/actentra_cli/main.py`
- `docs/guides/troubleshooting.md`
- `docs/reference/policy-reference.md`

Added:
- `core/actentra_core/diagnostics.py`
- `tests/unit/test_phase4_diagnostics.py`
- `ACTENTRA_PHASE4_INITIAL_AUDIT.md`
- `ACTENTRA_PHASE4_REPORT.md`
