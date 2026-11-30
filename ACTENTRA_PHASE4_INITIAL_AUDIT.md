# Actentra Phase 4: Initial Developer Experience & Diagnostics Audit

**Date:** 2026-11-30  
**Baseline Branch:** `release/phase1-phase2-integrity` (`81c257f`)  
**Audit Branch:** `feature/phase4-developer-experience`  

---

## 1. Scope Inspected

- Core error classes & lifecycle: `core/actentra_core/policy.py`, `budgets.py`, `warrants.py`, `receipts.py`, `lifecycle.py`, `canonicalize.py`, `context.py`
- Policy JSON schema: `spec/policy.v1.schema.json`, `tests/unit/test_policy.py`
- SDK & adapters: `sdk/python/actentra/boundary.py`, `sdk/python/actentra/__init__.py`, `sdk/python/actentra/adapters/function_calling.py`
- Executors: `executors/actentra_executors/fs.py`, `http.py`, `sqlite.py`, `verifiers.py`
- Gateway & MCP: `gateway/actentra_gateway/mcp_proxy.py`, `http_service.py`
- CLI & Docs: `cli/actentra_cli/main.py`, `docs/guides/troubleshooting.md`, `docs/reference/policy-reference.md`

---

## 2. Findings

| ID | Severity | Component | Finding | Proposed Improvement |
|---|---|---|---|---|
| **P4-01** | **High** | `spec/policy.v1.schema.json` vs `core/actentra_core/policy.py` & `budgets.py` | `policy.py` supports top-level `budgets` (`SessionBudgetConfig`) and `limits[].scope: "principal"`, but `spec/policy.v1.schema.json` has `additionalProperties: false` and `limits[].scope` enum `["session", "global"]`, causing `jsonschema.validate()` to reject valid policies using those features. Additionally, `SessionBudgetConfig.from_dict` silently falls back invalid `on_exceeded` values to `ASK` and does not reject unknown keys or negative/non-integer budget limits. | Update `spec/policy.v1.schema.json` additively (preserving all existing valid v1 policies) to include `principal` in `limits[].scope` and the `budgets` object; tighten `SessionBudgetConfig.from_dict` validation to raise `PolicyValidationError` on unknown keys, invalid `on_exceeded`, or non-positive integers; add schema + validation regression tests. |
| **P4-02** | **High** | `sdk/python/actentra/boundary.py` (`ActionBlockedError`, `PostconditionFailedError`) | `ActionBlockedError` only prints `[VERDICT] rule=... crossing=...: reason`. For `ASK`, it does not explain how to approve (`grant_approval(canonical_hash=...)` or `approval_callback`); for `default` deny, it does not explain that no rule matched `(tool, verb, resource)`; for `limit:`/`budget:`, it does not distinguish rate/budget limits from static rules. `PostconditionFailedError` lacks `error_code` / `crossing_id` and next-step guidance (`reconcile_outcome()`). | Add lightweight `DiagnosticInfo` / structured error codes (`error_code`, `category`, `component`, `next_step`, `to_diagnostic()`) without external dependencies, enrich `ActionBlockedError` and `PostconditionFailedError` messages safely (no secret leakage), and export diagnostic helpers cleanly. |
| **P4-03** | **Medium** | `core/actentra_core/policy.py` | `PolicyValidationError` messages report the invalid field but rarely list allowed keys/values or suggest `actentra policy check`. Invalid `resource` patterns (e.g., `path:../escape` or empty `path:`) are only caught at evaluation time or silently return `False` in `RuleMatch.matches`. | Include valid key/value hints in `PolicyValidationError` messages and validate `path:` resource patterns at load time where syntactically invalid (without breaking valid glob patterns). |
| **P4-04** | **Medium** | `executors/actentra_executors/{fs,http,sqlite}.py` | Unsupported tool/scheme `ExecutorError` messages do not list supported tools (`fs.list`, `fs.read`, `fs.write`, `fs.delete`; `http.get`, `http.post`, `http.request`; `sql.execute`) or expected resource schemes (`path:...`, `http(s)://...`, `sqlite:///...`). | Include supported tool names and expected resource schemes in `ExecutorError` messages while keeping SSRF/path/SQL security invariants intact. |
| **P4-05** | **Medium** | `gateway/actentra_gateway/mcp_proxy.py` | Blocked MCP `tools/call` responses (`ActionBlockedError` or `mcp:tool-definition-changed`) return plain text in `content[0]["text"]` without structured diagnostic metadata (`error_code`, `verdict`, `rule_id`, `crossing_id`). | Preserve backward-compatible `content[0]["text"]` and `isError: True`, and attach structured `_meta.actentra_diagnostic` metadata so MCP clients can inspect why a call was blocked. |
| **P4-06** | **Medium** | `cli/actentra_cli/main.py` | `actentra policy check` and `actentra dry-run` lack `--json` structured diagnostic output for CI/scripts, and `verify-log` failure output does not suggest recovery steps (`actentra checkpoint verify-trail`, backup restore). | Add `--json` option to `policy check` and `dry-run` and actionable next-step hints on `policy check` and `verify-log` failures. |
| **P4-07** | **Low** | `docs/guides/troubleshooting.md`, `docs/reference/policy-reference.md` | Troubleshooting and policy docs do not document the new structured error codes (`ACTENTRA_*`) or the `budgets` / `principal` limit configuration. | Document error codes, policy vs. infrastructure failure distinction, and `budgets`/`principal` configuration in `docs/`. |

---

## 3. Security & Compatibility Constraints

- Zero weakening of `defaults.verdict` (`deny`/`hold` only), deny-overrides precedence, canonicalization, TOCTOU checks, SSRF defenses, SQLite authorizer, or postcondition strictness.
- Zero leakage of secrets, credentials, or internal bypass hints in any error message or diagnostic payload.
- Backward-compatible exception hierarchy and `ActionBlockedError` / `PostconditionFailedError` attributes.
