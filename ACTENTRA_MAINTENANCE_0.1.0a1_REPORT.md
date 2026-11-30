# Actentra Maintenance Report (`0.1.0a1`)

**Date:** 2026-11-30  
**Branch:** `maintenance/phase7-remediation-and-doc-cleanup`  
**Target Branch:** `main`  
**Platform Verified:** Windows 11 (`amd64`), Python `3.12.12`, `uv`  

---

## 1. Security & Reliability Fixes Applied (Phase 7 Findings `P7-01`–`P7-04`)

1. **`P7-01` (Medium) — Unresolved Windows 8.3 short names (`sdk/python/actentra/boundary.py`):**
   - `path_resource()` now checks relative segments on Windows after `resolve_fs=True` and raises `CanonicalizationError` if an unresolved 8.3 short-name segment (`~<digits>`) remains, while still allowing valid existing OS paths (e.g. `RUNNER~1` in CI temp paths) to resolve to canonical long names.
2. **`P7-02` (Medium) — Bounded stdio reads in MCP proxy (`gateway/actentra_gateway/mcp_proxy.py`):**
   - Added `_read_bounded_line(stream, max_bytes=_MAX_LINE_BYTES)` using `readline(max_bytes + 1)` so neither `in_stream` nor `proc.stdout` can buffer unbounded memory when a peer omits `\n`.
3. **`P7-03` (Low) — Newly injected unpinned MCP tools tainted `untrusted` (`gateway/actentra_gateway/mcp_proxy.py`):**
   - After `tools/list` pinning has been established, calling an unpinned tool now tags provenance `trust="untrusted"` instead of `"unknown"`.
4. **`P7-04` (Low) — Consistent delegation rejection in strict shared-token mode (`core/actentra_core/identity.py`):**
   - `resolve_http_caller_context(..., enforce_strict_shared_token=True)` now raises `IdentitySecurityError` when `x-actentra-delegated-by` / `x-actentra-parent` is supplied without a verified grant.

Regression tests added in `tests/unit/test_phase7_remediations.py`.

---

## 2. Documentation Cleanup & Maintenance Process

- Removed 16 redundant/intermediate `.md` phase reports and unreferenced stale docs (`ACTENTRA_PHASE1_*`..`ACTENTRA_PHASE7_*`, `ACTENTRA_RELEASE_CANDIDATE_REPORT.md`, `ACTENTRA_RELEASE_CHECKLIST.md`, `docs/guides/developer-usability-report.md`, `docs/product-status.md`, `docs/development/naming-clearance.md`), plus the untracked local `ACTENTRA_11_TESTER_FEEDBACK_AUDIT.md`.
- Kept all core user/developer/security docs (`README.md`, `CHANGELOG.md`, `CONTRIBUTING.md`, `SECURITY.md`, `ACTENTRA_SECURITY_MODEL.md`, `ACTENTRA_RELEASE_READINESS_REPORT.md`, and `docs/`).
- Added [docs/development/maintenance.md](docs/development/maintenance.md) and linked it from [docs/README.md](docs/README.md).

---

## 3. Release & Publishing Automation (`.github/workflows/publish.yml`)

- Added `SHA256SUMS.txt` generation and a `github-release` job (`softprops/action-gh-release@v2`, `contents: write`) alongside the existing `publish` job (`pypa/gh-action-pypi-publish@release/v1` via Trusted Publishing) whenever a `v*` tag matching `pyproject.toml`'s `project.version` is pushed.

---

## 4. Verification Results

| Check | Result |
|---|---|
| `uv run --offline --no-sync ruff check core executors gateway sdk cli tests examples setup.py` | Passed (`All checks passed!`) |
| `uv run --offline --no-sync mypy` | Passed (`Success: no issues found in 44 source files`) |
| `uv run --offline --no-sync pytest -o addopts= -q tests/unit/test_phase7_remediations.py ... test_release_packaging.py` | Passed (`32 passed, 1 skipped`) |
| `uv run --offline --no-sync pytest -o addopts= -q -rs` (full suite) | **446 passed, 15 skipped** (`222.02s`) |

*(Skipped tests are the same Windows sandbox loopback `WinError 10013`, OS symlink/junction privilege, and 3 POSIX-only `dir_fd`/`O_NOFOLLOW` tests.)*
