# Actentra Phase 1 — Release Integrity Report

**Date:** 2026-11-29  
**Repository:** `SiddardhaShayini/Actentra`  
**Base Commit:** `65b9957c2c7bfbb2541c1bebef43e0eded28510c` (`main`)  
**Published PyPI Baseline (Preserved):** `actentra==0.1.0a0` (`v0.1.0a0`, commit `2c0357f`)  
**Prepared Staged Candidate (Not Published):** `actentra==0.1.0a1`  
**Platform:** Windows 11 (`Windows-11-10.0.26300-SP0`), Python `3.12.12`, `uv 0.10.2`

---

## 1. Root Cause Analysis (Why `0.1.0a0` Artifacts Omitted Examples & Docs)

Inspection of [pyproject.toml](pyproject.toml), [dist/actentra-0.1.0a0-py3-none-any.whl](dist/actentra-0.1.0a0-py3-none-any.whl), [dist/actentra-0.1.0a0.tar.gz](dist/actentra-0.1.0a0.tar.gz), and [.github/workflows/publish.yml](.github/workflows/publish.yml) confirmed the defects reported in [ACTENTRA_11_TESTER_FEEDBACK_AUDIT.md](ACTENTRA_11_TESTER_FEEDBACK_AUDIT.md):

1. **Missing `MANIFEST.in` and limited package discovery:** `[tool.setuptools.packages.find]` only discovered Python packages under `core`, `executors`, `gateway`, `sdk/python`, and `cli`, while `[tool.setuptools.package-data]` only included `actentra_gateway = ["*.html"]`. Because `examples/`, `docs/`, `policies/`, `spec/`, `corpus/`, and `tests/` sat outside those package roots with no `MANIFEST.in`, both the `0.1.0a0` wheel (48 files) and sdist omitted all examples and documentation files (aside from `README.md` in sdist and wheel `METADATA`).
2. **Stale release parity & broken PyPI metadata:** `0.1.0a0` was built from `2c0357f`, predating post-release fixes (`8aec173` POSIX root canonicalization), `examples/real_agent_demo/`, `ACTENTRA_SECURITY_MODEL.md`, `docs/`, and the updated `README.md` (which fixed the broken relative `<img src="assets/actentra-logo-dark.svg">` on PyPI). `pyproject.toml` also lacked `[project.urls]` and `classifiers`.
3. **Hardcoded version & missing provenance:** `AppServices.export_audit_bundle()` hardcoded `"actentra_version": "0.1.0a0"`, neither `actentra` nor `actentra_core` exposed `__version__` or build provenance, and `.github/workflows/publish.yml` published on any `v*` tag without verifying tag/version parity or testing the built wheel/sdist.
4. **Standalone example and quickstart portability gaps:** `examples/real_agent_demo/run_demo.py` and `agent.py` imported `examples.real_agent_demo.*` (assuming a repository checkout on `sys.path`), and `docs/guides/quickstart.md` paired `actentra init --workspace .` with `dry-run` examples hardcoded to `path:C:/work/notes.txt`.

---

## 2. Release Strategy Justification (`0.1.0a0` -> `0.1.0a1`)

1. **Preserve `0.1.0a0` untouched:** `actentra==0.1.0a0` is live on PyPI with PEP 740 Sigstore attestation. Overwriting or replacing `0.1.0a0` is prohibited by PyPI immutability and Phase 1 restrictions. Both `dist/actentra-0.1.0a0-py3-none-any.whl` and `dist/actentra-0.1.0a0.tar.gz` were preserved unmodified.
2. **Advance to `0.1.0a1` (PEP 440 alpha):** `0.1.0a1` captures the post-`0.1.0a0` POSIX canonicalization fixes, `examples/real_agent_demo/`, complete `docs/`, bundled wheel resources, `MANIFEST.in` sdist completeness, and embedded artifact provenance—without prematurely claiming `0.1.0b1` or `0.1.0` before Phase 2 verifies Linux/macOS CI and privileged POSIX `dir_fd` symlink races.
3. **Stage locally, do not publish:** Artifacts were built and verified locally in isolated virtual environments; nothing was pushed or published to PyPI.

---

## 3. Changes Implemented

### Packaging, Bundling & Artifact Provenance
- **[MANIFEST.in](MANIFEST.in):** Added explicit sdist inclusion rules for root documentation (`README.md`, `CHANGELOG.md`, `CONTRIBUTING.md`, `ACTENTRA_SECURITY_MODEL.md`, `ACTENTRA_RELEASE_READINESS_REPORT.md`), `docs/`, `examples/`, `policies/`, `spec/`, `corpus/`, `tests/`, `gateway/actentra_gateway/*.html`, `setup.py`, and `pyproject.toml`, while excluding `__pycache__`, `*.py[cod]`, `*.db*`, `.actentra`, `.git`, `.venv`, `dist`, `build`, and `.ipynb_checkpoints`.
- **[setup.py](setup.py):** Added `ActentraSdist` (stamps `sdk/python/actentra/_provenance.json` and `ARTIFACT_PROVENANCE.json` into the sdist release tree without dirtying git) and `ActentraBuildPy` (bundles `examples/`, `docs/`, `policies/`, and key root Markdown docs into `actentra/_bundled/`, stamps `actentra/_provenance.json`, and registers all bundled outputs for wheel `RECORD` hashing).
- **[pyproject.toml](pyproject.toml):** Added `keywords`, PEP 639-compliant `classifiers`, and `[project.urls]` (`Homepage`, `Repository`, `Documentation`, `Changelog`, `Issues`), and bumped `version` to `"0.1.0a1"` after justifying the release strategy.

### Version, Resource Discovery & Standalone Execution
- **[core/actentra_core/version.py](core/actentra_core/version.py):** Added single-source `PACKAGE_NAME`, `PACKAGE_VERSION = "0.1.0a1"`, `get_version()`, `get_installed_metadata_version()`, and `get_build_provenance()`.
- **[core/actentra_core/\_\_init\_\_.py](core/actentra_core/__init__.py):** Exported the version and provenance symbols.
- **[gateway/actentra_gateway/services.py](gateway/actentra_gateway/services.py):** Replaced hardcoded `"actentra_version": "0.1.0a0"` in `export_audit_bundle()` with `get_version()`.
- **[sdk/python/actentra/resources.py](sdk/python/actentra/resources.py):** Added `bundled_root()`, `bundled_examples_dir()`, `bundled_docs_dir()`, `bundled_policies_dir()`, `list_bundled_examples()`, `resolve_bundled_example()`, `export_bundled_examples()`, `list_bundled_docs()`, `resolve_bundled_doc()`, and `get_provenance()`, preferring installed `actentra/_bundled` and falling back to repository checkout root in editable mode.
- **[sdk/python/actentra/\_\_init\_\_.py](sdk/python/actentra/__init__.py):** Exported `__version__`, `get_provenance`, and bundled resource helpers.
- **[examples/real_agent_demo/agent.py](examples/real_agent_demo/agent.py) & [examples/real_agent_demo/run_demo.py](examples/real_agent_demo/run_demo.py):** Added `__package__`-aware relative/standalone imports so `real_agent_demo` runs both via `examples.real_agent_demo` in the repo and directly from `actentra/_bundled/examples/real_agent_demo/` or an exported directory without a repo checkout. Existing user modifications in [examples/real_agent_demo/actentra_real_agent_demo.ipynb](examples/real_agent_demo/actentra_real_agent_demo.ipynb) were preserved untouched.

### CLI, Documentation & Release Workflow
- **[cli/actentra_cli/main.py](cli/actentra_cli/main.py):** Added `--version` / `-V`, `version`, `provenance [--json]`, `examples list|run|export`, and `docs list|path|show`.
- **[README.md](README.md), [docs/guides/quickstart.md](docs/guides/quickstart.md), [docs/reference/api-reference.md](docs/reference/api-reference.md), [CHANGELOG.md](CHANGELOG.md), [CONTRIBUTING.md](CONTRIBUTING.md), [docs/guides/developer-usability-report.md](docs/guides/developer-usability-report.md):** Synchronized version metadata (`0.1.0a0` published vs. `0.1.0a1` candidate), documented wheel-first CLI commands, and fixed `docs/guides/quickstart.md` `dry-run` instructions to use `path_resource(...)` matching `actentra init --workspace .` instead of hardcoded `C:/work/notes.txt`.
- **[.github/workflows/publish.yml](.github/workflows/publish.yml):** Added a pre-publish `verify-and-build` job checking `v<version>` tag parity against `pyproject.toml`, running `ruff`, `mypy`, and `tests/unit/test_release_packaging.py` before building and publishing.

### Automated Packaging Tests
- **[tests/unit/test_release_packaging.py](tests/unit/test_release_packaging.py):** Added automated tests verifying metadata/docs parity, CLI `version`/`provenance`/`examples`/`docs` commands, built wheel & sdist contents and `RECORD`/`METADATA`, and end-to-end clean-venv wheel installation outside the repo (`ALLOW`, `DENY`, `ASK`, approval, `digest_match` postcondition, `verify_receipts(verify_envelopes=True)`, bundled example execution, and exported standalone `real_agent_demo` execution).

---

## 4. Built Artifact Inventory & Provenance

Built via `uv build --offline` into `dist/` (preserving `0.1.0a0` artifacts):

| Artifact | Size (bytes) | SHA-256 | Contents Summary |
|---|---:|---|---|
| `dist/actentra-0.1.0a0-py3-none-any.whl` *(preserved)* | 242,932 | `ae41e1f9020e2dafd46f4a9bf3b7f1207038e17e34d1490932df6106f7327d95` | Historical `0.1.0a0` wheel (untouched) |
| `dist/actentra-0.1.0a0.tar.gz` *(preserved)* | 222,578 | `c4991936a16b2a555ec6725341b4b9ed45e5ad4b648e9f248e6e2e70d0dc91df` | Historical `0.1.0a0` sdist (untouched) |
| `dist/actentra-0.1.0a1-py3-none-any.whl` *(candidate)* | 437,666 | `7a62bd6209439c5202d59317da84a535cd29a3d648940b83b644175eb7ded32c` | **100** entries total: 5 Python packages + `console.html` + `LICENSE` + **49** `actentra/_bundled/` files (14 example files, 31 docs under `docs/` + 4 root `.md` files, `starter.yaml`) + `actentra/_provenance.json` + `.dist-info/` |
| `dist/actentra-0.1.0a1.tar.gz` *(candidate)* | 531,748 | `ac15b891fee4f8137ef4b3b1774d0ade7f15f96ad17e6754032114c9e9504437` | **215** entries total: all 5 source packages, `docs/`, `examples/`, `policies/`, `spec/`, `corpus/`, `tests/`, `MANIFEST.in`, `setup.py`, `pyproject.toml`, root `.md` docs, `ARTIFACT_PROVENANCE.json`, and `sdk/python/actentra/_provenance.json` |

Embedded `actentra/_provenance.json` inside `dist/actentra-0.1.0a1-py3-none-any.whl`:
- `package`: `"actentra"`, `version`: `"0.1.0a1"`
- `source_commit`: `"65b9957c2c7bfbb2541c1bebef43e0eded28510c"` (`65b9957`, branch `main`, commit timestamp `2026-11-28T13:04:46+05:30`)
- `git_dirty`: `true` (reflecting uncommitted Phase 1 changes and preserved notebook edits in the working tree)
- `sdist_built_at_utc`: `"2026-11-29T10:00:19Z"`, `wheel_built_at_utc`: `"2026-11-29T10:00:23Z"`
- `build_backend`: `"setuptools.build_meta"`, `build_python`: `"3.12.12"`, `build_platform`: `"Windows-11-10.0.26300-SP0"`

---

## 5. Verification Commands & Actual Results

### 5.1 Repository Static Analysis & Full Test Suite
```powershell
uv run --no-sync ruff check core executors gateway sdk cli tests setup.py
# -> All checks passed!

uv run --no-sync mypy
# -> Success: no issues found in 43 source files

uv run --no-sync pytest -o addopts= -q -rs
# -> 417 passed, 10 skipped in 84.43s (0:01:24)
```
The 10 skips are pre-existing environment restrictions in the sandboxed Windows run: 7 loopback socket permission skips (`WinError 10013` across `test_developer_usability.py:398`, `test_http_executor.py:185,247`, `test_phase3_remote_gateway_security.py:429,514,941`, `test_phase4_mtls_principal_binding.py:473`) and 3 OS symlink/junction privilege skips (`test_fs_executor.py:187,207`, `test_phase3_fs_race_confinement.py:301`).

### 5.2 Isolated Release Packaging Test Suite
```powershell
uv run --no-sync pytest tests/unit/test_release_packaging.py -o addopts= -v
# -> 3 passed in 27.19s
```

### 5.3 Standalone Clean-Venv Wheel Verification (Outside Repo Checkout)
Installed `dist/actentra-0.1.0a1-py3-none-any.whl` offline into isolated temporary virtual environments (`actentra==0.1.0a1` + 17 runtime dependencies) and executed from temporary working directories outside `D:\Actentra`:

1. **Version & Provenance (`actentra --version`, `actentra provenance`):**
   - `actentra 0.1.0a1`
   - `Provenance Source: embedded_artifact`, `Source Commit: 65b9957c2c7bfbb2541c1bebef43e0eded28510c`, `Working Tree Dirty: True`, `Built At (UTC): 2026-11-29T10:00:19Z`.
2. **Documented Quickstart (`Boundary.from_yaml`, `ALLOW`, `DENY`, `ASK` + approval, `digest_match`, `verify_receipts`):**
   - `Authorized: 01M8KC2Y0HXE9FF7QGJ1YRTV3H allow success externally_verified True`
   - `Blocked: deny deny-env-files`
   - `Lifecycle: succeeded Chain OK: True`
   - `actentra verify-log receipts.db -e` -> `OK verified 3 record(s) (including action envelopes); head=sha256:08456607106484653f8bba0818cbf93e01c5dc552a3b51b6fd62e03071a10999`
3. **Policy Init, Validation & Dry-Run (`actentra init . --workspace .`, `policy check`, `dry-run`):**
   - `OK policy=local-workspace mode=enforce version=v1:sha256:9230def3deed rules=6 limits=1`
   - `actentra dry-run -p actentra.policy.yaml -t fs.read -r <notes_res> -v read` -> `Predicted Verdict : ALLOW`, `Matched Rule : allow-workspace-reads`
4. **Bundled Filesystem & Agent Examples (`actentra examples list`, `examples run ...`):**
   - `minimal_file_write`: `Allowed : True`, `Verdict : allow (rule=ask-workspace-write:approved)`, `Evidence Status : externally_verified`, `Verified : True`, `Observation : digest_match -> verified`, `Hash-Chain Check: ok=True, records=2`.
   - `minimal_blocked_action`: `[DENY] rule=block-privilege-escalation` on `.env`, unapproved `ASK` (`allowed=False, verdict=ask, file_exists=False`), traversal `CanonicalizationError` rejection, `Hash-Chain Check: ok=True, records=2`.
   - `real_agent_demo` (scripted): `Protected file unchanged : True`, `False-success ghost absent: True`, `Approved file created : True`, `Hash-chain integrity : ok=True, records=9`.
5. **Documentation Accessibility (`actentra docs list`, `actentra docs path quickstart`, `actentra docs show quickstart`):**
   - Returned `...\venv\Lib\site-packages\actentra\_bundled\docs\guides\quickstart.md` and printed full quickstart Markdown.

---

## 6. Known Limitations

1. **Uncommitted working tree (`git_dirty: true`):** The staged `0.1.0a1` build was produced before committing Phase 1 changes and preserves the user's pre-existing notebook modification in `examples/real_agent_demo/actentra_real_agent_demo.ipynb`. Any published release must be built from a clean tagged commit.
2. **Windows-only Phase 1 verification:** All Phase 1 builds and clean-venv tests ran on Windows 11 (`amd64`, Python `3.12.12`). Linux/macOS full `pytest`, wheel installation, and real POSIX `dir_fd` symlink race tests remain deferred to Phase 2.
3. **Sandbox skips in local run:** 7 loopback socket tests (`WinError 10013`) and 3 OS symlink/junction privilege tests skipped in this sandboxed environment; `gateway_http_example.py` was exercised in `test_developer_usability.py` only up to its sandbox skip guard (`WinError 10013`), while `http_service` / `minimal_file_write` / `minimal_blocked_action` / `real_agent_demo` ran end-to-end.
4. **Legacy `starter.yaml` Windows path:** `policies/examples/starter.yaml` intentionally retains `path:C:/work/**` for compatibility with existing test suites and `corpus/benign/sample_actions.jsonl`; `actentra init --workspace .` is the portable policy generator for non-`C:/work` and POSIX workspaces.
5. **Unpublished candidate:** `0.1.0a1` is staged locally in `dist/` and has not been uploaded to PyPI or TestPyPI.

---

## 7. Release Recommendation

**Hold publishing `0.1.0a1` to PyPI until:**
1. Phase 1 changes are reviewed and committed cleanly (deciding separately whether to include or keep out the local notebook edit), and
2. Phase 2 completes cross-platform CI (`ubuntu-latest` / `macos-latest`) and real POSIX `dir_fd` symlink race verification.

Once Phase 2 passes on a clean commit, tagging `v0.1.0a1` will trigger the hardened [.github/workflows/publish.yml](.github/workflows/publish.yml) pipeline to verify version parity, run packaging/clean-venv smoke checks, build clean-commit (`git_dirty: false`) artifacts with bundled examples/docs and provenance, and publish via Trusted Publishing without altering `0.1.0a0`.
