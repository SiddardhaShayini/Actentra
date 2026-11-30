# Actentra Phase 7: Independent Security Findings (`0.1.0-rc1`)

**Date:** 2026-11-30  
**Target Release Candidate:** `actentra==0.1.0a1` (`release/0.1.0-rc1`, commit `bb8a43e`, built from `main` `29c5727`)  
**Summary:** **0 Critical**, **0 High**, **2 Medium**, **2 Low**, **2 Informational**.

---

## P7-01 — Windows 8.3 Short Names Not Rejected by `path_resource()` / `canonicalize_windows_path(..., resolve_fs=False)`

- **Severity:** **Medium** (Confirmed Code / Theoretical Policy-Bypass Surface on NTFS volumes with 8.3 enabled)
- **Affected Component:** `core/actentra_core/canonicalize.py` (`_validate_windows_segment`, `canonicalize_windows_path`), `sdk/python/actentra/boundary.py` (`path_resource`), `docs/guides/troubleshooting.md`
- **Security Impact:** `path_resource()` uses `resolve_fs=False` and does not reject `~1`-style 8.3 short names. On Windows NTFS volumes with 8.3 short-name generation enabled, referencing a sensitive file inside `workspace_root` (e.g., `.env`) via its short name causes `assess_risk()` to inspect the unexpanded short name rather than `.env`, potentially missing the `privilege-escalation` risk tag during policy evaluation. (`LocalFSExecutor` still enforces `workspace_root` containment via handle-relative `GetFinalPathNameByHandleW`.) Also contradicts `docs/guides/troubleshooting.md`, which states 8.3 short names raise `CanonicalizationError`.
- **Reproduction Steps & Evidence:** Against the installed `0.1.0a1` wheel: `path_resource("PROGRA~1", workspace_root=ws)` returned `path:c:/.../ws/progra~1` instead of raising `CanonicalizationError`.
- **Root Cause:** `_validate_windows_segment` does not check for Windows 8.3 tilde short-name segments; expansion relies on `resolve_fs=True` (`os.path.realpath`).
- **Recommended Remediation:** Reject 8.3 short-name patterns (or expand via `resolve_fs=True` when the file exists) inside `canonicalize_windows_path` / `path_resource`, or update docs if short names are intentionally resolved only at execution time.
- **Regression Test Recommendation:** Add a unit test asserting `path_resource("PROGRA~1", workspace_root=ws)` and `path_resource("ENV~1", workspace_root=ws)` raise `CanonicalizationError` (or resolve to canonical long name before `assess_risk`).

---

## P7-02 — Unbounded `readline()` Before 2 MiB Limit Check in `MCPStdioProxy` `serve_stdio`

- **Severity:** **Medium** (Confirmed Code / Theoretical Memory Exhaustion DoS)
- **Affected Component:** `gateway/actentra_gateway/mcp_proxy.py` (`serve_stdio`, lines 308, 326)
- **Security Impact:** `serve_stdio` checks `len(...encode("utf-8")) > _MAX_LINE_BYTES` (2 MiB) **after** `proc.stdout.readline()` and `for raw_line in in_stream:` return. A hostile client or downstream MCP server streaming a multi-hundred-megabyte payload without `\n` can exhaust process memory before the 2 MiB check executes.
- **Reproduction Steps & Evidence:** Source inspection of `mcp_proxy.py:308,326`. When newline-terminated, a 2.1 MB JSON-RPC payload was confirmed rejected (`exceeds 2 MiB limit`).
- **Root Cause:** Python's `readline()` buffers until `\n` or EOF when called without a size cap.
- **Recommended Remediation:** Pass `size=_MAX_LINE_BYTES + 1` (or read bounded chunks) when reading lines from `in_stream` and `proc.stdout`, failing closed immediately when the bound is exceeded without `\n`.
- **Regression Test Recommendation:** Test `serve_stdio` with a stream exceeding `_MAX_LINE_BYTES` with no newline character and assert bounded read + error response.

---

## P7-03 — Newly Injected Unpinned MCP Tools Receive `trust="unknown"` Instead of `trust="untrusted"`

- **Severity:** **Low** (Confirmed Code)
- **Affected Component:** `gateway/actentra_gateway/mcp_proxy.py` (`handle_message`, lines 224–225)
- **Security Impact:** `MCPStdioProxy` pins tools seen in `tools/list` and blocks mutations to pinned tools (`mcp:tool-definition-changed`). If a downstream server adds a new, previously unseen tool mid-session, `tools/call` tags its provenance `trust="unknown"` rather than `trust="untrusted"`. Default-deny blocks unknown tools unless a wildcard rule allows `mcp.*`, in which case `taint: untrusted` rules would not fire.
- **Reproduction Steps & Evidence:** Source inspection of `mcp_proxy.py:224-225`.
- **Root Cause:** `ProvenanceItem(source=f"mcp:{raw_name}", trust="unknown")` is used for unpinned tools.
- **Recommended Remediation:** Tag unpinned tools added after initial `tools/list` pinning as `trust="untrusted"` (or reject new tools added after initial `tools/list` handshake).
- **Regression Test Recommendation:** Add a test where a second `tools/list` introduces a brand-new tool and verify it is blocked or tainted `untrusted`.

---

## P7-04 — Inconsistent Rejection of `x-actentra-delegated-by` Under Shared-Token vs `token_principals` Modes

- **Severity:** **Low** (Confirmed Runtime Behavior — Safe Fail-Closed, Inconsistent Error Signaling)
- **Affected Component:** `core/actentra_core/identity.py` (`resolve_http_caller_context`, lines 1724–1740)
- **Security Impact:** Under `token_principals`, supplying an unattested `x-actentra-delegated-by` header raises `IdentitySecurityError`. Under `expected_token` + `enforce_strict_shared_token=True`, `x-actentra-delegated-by` is silently ignored (`delegated_by=None`, `principal_id="shared-gateway-operator"`). No privilege escalation occurs, but callers receive silent ignore instead of an explicit error.
- **Reproduction Steps & Evidence:** Reproduced on installed `0.1.0a1` wheel (`1b` returned `shared-gateway-operator` with `delegated_by=None`; `1c` raised `IdentitySecurityError`).
- **Root Cause:** Shared-token branch returns `CallerContext` before inspecting `claimed_delegation`.
- **Recommended Remediation:** Raise `IdentitySecurityError` in `enforce_strict_shared_token` mode when `claimed_delegation` is supplied without a valid grant.
- **Regression Test Recommendation:** Add a unit test asserting `resolve_http_caller_context(..., expected_token=..., enforce_strict_shared_token=True)` rejects `x-actentra-delegated-by`.

---

## P7-05 — Platform & Sandbox Coverage Limitations (Linux/macOS Real Symlink Races)

- **Severity:** **Informational**
- **Affected Component:** `executors/actentra_executors/fs.py`, `tests/unit/test_posix_fs_security.py`, `tests/unit/test_phase3_fs_race_confinement.py`
- **Impact:** On Windows 11 sandbox, `10` security/filesystem/loopback tests and `15` total tests were skipped due to sandbox `WinError 10013` loopback restrictions, OS symlink/junction privilege, and POSIX-only tests. Real Linux/macOS `dir_fd` / `O_NOFOLLOW` symlink race execution requires running `.github/workflows/ci.yml` on `ubuntu-latest` and `macos-latest`.

---

## P7-06 — Offline Dependency Vulnerability Scanning Not Executed

- **Severity:** **Informational**
- **Affected Component:** Runtime dependencies (`pyyaml==6.0.3`, `cryptography==50.0.2`, `typer==0.29.1`, `pydantic==2.14.3`)
- **Impact:** Environment was offline; `pip-audit` / OSV advisory lookup was not executed. Source scan confirmed zero occurrences of `yaml.load(`, `shell=True`, `pickle`, `marshal`, `eval(`, `exec(`, or `tempfile.mktemp`.
