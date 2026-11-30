# Actentra Phase 3: Portable Onboarding, Examples & Policies Report

**Date:** 2026-11-30  
**Branch:** `release/phase1-phase2-integrity` (based on `main` + Phase 1/2 integrity & POSIX hardening)  
**Platform Verified:** Windows 11 (`amd64`), Python `3.12.12`, `uv`  

---

## 1. Initial Usability Findings (Independent Audit)

1. **Hardcoded `C:/work/**` paths in `actentra init` and docs:**
   - `actentra init` without `--workspace` previously wrote `_DEFAULT_STARTER_POLICY` with `resource: "path:C:/work/**"`, failing closed on Linux/macOS and any Windows directory outside `C:\work`.
   - `docs/guides/developer-guide.md` and `docs/guides/troubleshooting.md` also referenced `path:C:/work/**` as the default example pattern.
2. **Incomplete Quickstart first-use flow:**
   - `docs/guides/quickstart.md` did not clearly walk a new developer through observing all three primary policy outcomes (`ALLOW`, `DENY`, and unapproved `ASK` -> approved `ASK` + `digest_match` verification) in one sequence.
3. **Missing policy reference and portable policy templates:**
   - `policies/examples/` contained only `starter.yaml` (which uses `path:C:/work/**` and is referenced by regression tests). There were no portable templates for AI-agent taint/egress or read-only SQLite, and no dedicated `docs/reference/policy-reference.md`.
4. **Unorganized examples & missing Intermediate / MCP examples:**
   - `examples/` had no `examples/README.md` organizing examples by skill level (Beginner, Intermediate, Advanced, Specialized).
   - No dedicated intermediate example covered `PolicyValidationError`, `boundary.dry_run()`, `ALLOW`/`DENY`/`ASK`, `grant_approval()`, and receipt inspection together.
   - No minimal single-file Python agent integration example existed (only `agent_function_calling.py` for `FunctionCallAdapter` and the multi-file `examples/real_agent_demo/`).
   - No runnable MCP example or dedicated MCP integration guide existed, even though `MCPStdioProxy` and `actentra mcp-proxy` are implemented.
5. **CLI Reference gap:**
   - `docs/reference/api-reference.md` listed CLI command names in 7 summary bullets without flags, examples, or exit codes.

---

## 2. Changes Made

- **`cli/actentra_cli/main.py`:** Updated `actentra init [DIR]` so that even when `--workspace` is omitted, it scopes the generated `actentra.policy.yaml` to `directory.resolve()` (preserving `policy_id: local-default` for compatibility, while using `policy_id: local-workspace` when `--workspace` is passed).
- **`sdk/python/actentra/resources.py`:** Updated `_EXAMPLE_CATALOG` with level tags (`[Beginner]`, `[Intermediate]`, `[Advanced]`, `[Specialized]`) and added `policy_approvals_receipts`, `minimal_agent_integration`, and `mcp_stdio_example`. Added `_DOC_ALIASES` entries for `policy-reference`, `cli-reference`, `mcp-integration`, and `examples`.
- **`tests/unit/test_developer_usability.py`:** Extended `test_examples_run_end_to_end` to run `policy_approvals_receipts.py`, `minimal_agent_integration.py`, and `mcp_stdio_example.py`, and added `test_cli_init_defaults_to_target_directory`.

---

## 3. Documentation & Examples Added or Updated

### New Examples (Organized in `examples/README.md`)
- **Beginner:** `minimal_file_write.py`, `minimal_blocked_action.py` (existing, cataloged)
- **Intermediate:** `examples/policy_approvals_receipts.py` (new) + `gateway_demo.py`
- **Advanced:** `examples/minimal_agent_integration.py` (new) + `agent_function_calling.py` + `real_agent_demo/run_demo.py`
- **Specialized:** `examples/mcp_stdio_example.py` (new; uses `MCPStdioProxy.handle_message`) + `gateway_http_example.py`

### New & Updated Documentation
- `docs/reference/policy-reference.md` (new): `ALLOW`, `DENY`, `ASK`, `HOLD`, deny-overrides precedence, `match` fields, resource scopes, `assess_risk` tags, avoiding overly broad permissions, and `PolicyValidationError`.
- `docs/reference/cli-reference.md` (new): CLI commands, flags, exit codes, and examples.
- `docs/guides/mcp-integration.md` (new): `MCPStdioProxy`, `actentra mcp-proxy`, `tools/list` SHA-256 pinning (`mcp:tool-definition-changed`), `default_mcp_tool_mapper`, and limitations.
- `examples/README.md` (new): 4-level example index with prerequisites, commands, expected outputs, and failure cases.
- `docs/guides/quickstart.md`, `docs/guides/ai-agent-integration.md`, `docs/guides/developer-guide.md`, `docs/guides/troubleshooting.md`, `docs/README.md`, and `README.md` (updated).

---

## 4. Installation & First-Use Verification (Verified)

Built the `actentra-0.1.0a1-py3-none-any.whl` wheel offline (`uv build --offline --clear --out-dir dist-ci`), installed it into a clean temporary virtual environment outside `D:\Actentra`, and verified:
- `actentra --version` (`0.1.0a1`) and `actentra provenance`
- `actentra init` (without `--workspace`) generated a valid policy scoped to the temp directory; `actentra policy check actentra.policy.yaml` passed
- `actentra docs path policy-reference`, `cli-reference`, and `mcp-integration` resolved inside `_bundled/docs/`
- Standalone quickstart script executed outside the repo printed:
  - `QS_ALLOW: allow True`
  - `QS_DENY: deny de`
  - `QS_ASK_HELD: ask False`
  - `QS_ASK_OK: allow True True` (postcondition verified + hash chain `ok=True`)

---

## 5. Agent Integration Verification (Verified)

- Ran `actentra examples run minimal_agent_integration` from the clean-venv wheel outside the repo:
  - Model-proposed `fs.read` (`notes.txt`) allowed and executed via `LocalFSExecutor`.
  - Model-proposed `fs.read` (`.env`) denied fail-closed (`deny-sensitive-paths`).
  - Model-proposed `fs.write` (`output/report.txt`) held on `ASK`, approved via `grant_approval(canonical_hash=...)`, executed, and verified (`digest_match`).
  - Receipt inspection and `verify_receipts(verify_envelopes=True)` returned `ok=True`.
- Ran `actentra examples run agent_function_calling` and `actentra examples run real_agent_demo` (scripted offline mode) from the clean-venv wheel outside the repo; both exited `0` with `Hash-chain integrity: ok=True`.

---

## 6. Policy Examples & Validation (Verified)

Added portable templates in `policies/examples/`:
- `policies/examples/README.md`
- `policies/examples/agent_taint_guard.yaml`
- `policies/examples/sqlite_readonly.yaml`
- Preserved `policies/examples/starter.yaml` for regression test compatibility.

Verified `actentra policy check` on `actentra.policy.yaml` (generated by `init`), `agent_taint_guard.yaml`, and `sqlite_readonly.yaml` from the installed wheel bundle.

---

## 7. Cross-Platform Results & Untested Items

- **Verified locally (Windows 11):** All `ruff`, `mypy`, `pytest`, and clean-venv wheel tests ran and passed on Windows 11.
- **Not run in this session:**
  - GitHub Actions 3-OS CI (`ubuntu-latest`, `macos-latest`, `windows-latest`) was **not** triggered in this session because changes have not been pushed/merged.
  - Live Ollama/OpenAI LLM execution of `real_agent_demo` was not re-run in this offline sandboxed session (only `--backend scripted` was run).
  - `gateway_http_example.py` and 10 other loopback/symlink tests were skipped in the Windows sandbox (`WinError 10013` / OS symlink privilege), plus 4 POSIX-only `dir_fd`/`O_NOFOLLOW` tests skipped on Windows.

---

## 8. Remaining Usability Problems

1. `policies/examples/starter.yaml` still contains `path:C:/work/**` because existing golden/property/replay/MCP tests replace `"path:C:/work"` on it; documented in `policies/examples/README.md`.
2. `spec/policy.v1.schema.json` does not yet list `budgets` or `limits[].scope: "principal"` supported by `core/actentra_core/policy.py` (left untouched to avoid changing schema contracts outside onboarding scope).
3. `actentra dry-run` requires passing a canonical `path:...` string manually when testing filesystem rules from the CLI.

---

## 9. Exact Changed & Added Files

Modified:
- `README.md`
- `cli/actentra_cli/main.py`
- `sdk/python/actentra/resources.py`
- `docs/README.md`
- `docs/guides/quickstart.md`
- `docs/guides/ai-agent-integration.md`
- `docs/guides/developer-guide.md`
- `docs/guides/troubleshooting.md`
- `tests/unit/test_developer_usability.py`

Added:
- `examples/README.md`
- `examples/policy_approvals_receipts.py`
- `examples/minimal_agent_integration.py`
- `examples/mcp_stdio_example.py`
- `policies/examples/README.md`
- `policies/examples/agent_taint_guard.yaml`
- `policies/examples/sqlite_readonly.yaml`
- `docs/reference/policy-reference.md`
- `docs/reference/cli-reference.md`
- `docs/guides/mcp-integration.md`
- `ACTENTRA_PHASE3_ONBOARDING_REPORT.md`

*(Preserved untouched: pre-existing local modification in `examples/real_agent_demo/actentra_real_agent_demo.ipynb` and untracked `ACTENTRA_11_TESTER_FEEDBACK_AUDIT.md`.)*

---

## 10. Tests & Commands Executed

| Command | Result |
|---|---|
| `uv run ruff check core executors gateway sdk cli tests examples setup.py` | Passed (`All checks passed!`) |
| `uv run mypy` | Passed (`Success: no issues found in 43 source files`) |
| `uv run pytest -o addopts= -q tests/unit/test_developer_usability.py tests/golden/test_golden_sdk_cli.py tests/unit/test_release_packaging.py` | Passed (`24 passed, 1 skipped`) |
| `uv run pytest -o addopts= -q -rs` | Passed (`432 passed, 15 skipped in 211.02s`) |
| `uv build --offline --clear --out-dir dist-ci` + clean-venv wheel install outside repo | Built `actentra-0.1.0a1-py3-none-any.whl`; `init`, `policy check`, `docs path`, quickstart script, and 8 bundled examples (`minimal_file_write`, `minimal_blocked_action`, `policy_approvals_receipts`, `minimal_agent_integration`, `agent_function_calling`, `mcp_stdio_example`, `gateway_demo`, `real_agent_demo`) all exited `0` |
