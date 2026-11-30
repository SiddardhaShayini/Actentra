# Actentra Release Candidate Validation Report (`0.1.0a1` / `release/0.1.0-rc1`)

**Date:** 2026-11-30  
**Release Candidate Branch:** `release/0.1.0-rc1`  
**Baseline Commit (Main):** `29c5727d1a7c51d7d1744001e9d735dde863909b` (`29c5727`, Phases 1–4 merged)  
**Target Package Version:** `0.1.0a1` (pre-1.0 alpha; published `0.1.0a0` untouched)  
**Validation Host:** Windows 11 (`amd64`), Python `3.12.12`, `uv`  

---

## 1. Release Baseline

- **Package Name & Version:** `actentra` `0.1.0a1` (`pyproject.toml` and `core/actentra_core/version.py`)
- **Python Compatibility:** `>=3.12` (`3.12`, `3.13` classifiers)
- **Supported Operating Systems (CI matrix):** `ubuntu-latest`, `macos-latest`, `windows-latest` (`.github/workflows/ci.yml`)
- **Runtime Dependencies:** `PyYAML>=6.0,<7.0`, `cryptography>=43.0`, `typer>=0.12,<1.0`
- **Optional Dev Dependencies:** `pytest>=8.0`, `hypothesis>=6.100`, `jsonschema>=4.20`, `mypy>=1.10`, `ruff>=0.6`, `psutil>=6.0`, `types-PyYAML>=6.0`
- **CLI Entry Point:** `actentra = "actentra_cli.main:app"`

---

## 2. Source & Wheel Build + Artifact Checksums

Built with `uv build --offline --clear --out-dir dist-rc1` from `29c5727`:

| Artifact | SHA-256 Checksum | Contents Check |
|---|---|---|
| `actentra-0.1.0a1-py3-none-any.whl` | `097E51A2AF1C37BF46F127C4212D196737A0438E940956A4734A8A1D46A264BF` | `111` files (`actentra`, `actentra_core`, `actentra_executors`, `actentra_gateway`, `actentra_cli`, `actentra/_bundled/{docs,examples,policies}`, `_provenance.json`). `0` unintended/secret/dev files. |
| `actentra-0.1.0a1.tar.gz` | `5789B6D75E6755C44B3CBB73112270511BAF227496DAE98F817A7D3A60235FFF` | `237` files (`MANIFEST.in` tree + `ARTIFACT_PROVENANCE.json`). `0` unintended/secret/dev files. |

*(Note: `git_dirty: true` in `_provenance.json` during local build reflects the two pre-existing untracked/modified local files preserved in the working tree: `examples/real_agent_demo/actentra_real_agent_demo.ipynb` and `ACTENTRA_11_TESTER_FEEDBACK_AUDIT.md`.)*

---

## 3. Clean-Environment Installation & End-to-End Verification

Both `actentra-0.1.0a1-py3-none-any.whl` (`venv-whl`, `116` installed files) and `actentra-0.1.0a1.tar.gz` (`venv-sdist`) were installed into separate isolated virtual environments outside `D:\Actentra` and executed from an external working directory:

- **Wheel venv (`venv-whl`):**
  - `actentra --version` -> `actentra 0.1.0a1`
  - `actentra provenance --json` -> `version: "0.1.0a1"`, `source_commit_short: "29c5727"`, `provenance_source: "embedded_artifact"`
  - `actentra init` + `actentra policy check actentra.policy.yaml --json` -> `{"ok": true, "policy_id": "local-default", "rules": 6, "limits": 1, "warnings": []}`
  - `actentra docs path policy-reference|cli-reference|mcp-integration` -> resolved inside `actentra/_bundled/docs/`
  - `actentra examples run` passed (`exit 0`) for: `minimal_file_write`, `minimal_blocked_action`, `policy_approvals_receipts`, `minimal_agent_integration`, `agent_function_calling`, `mcp_stdio_example`, `gateway_demo`, `real_agent_demo` (scripted offline mode).
- **Sdist venv (`venv-sdist`):**
  - `actentra --version` -> `actentra 0.1.0a1`
  - `actentra examples run minimal_file_write` -> `Verified: True`, `Hash-Chain Check: ok=True`
  - `actentra examples run mcp_stdio_example` -> `Hash-chain integrity: ok=True, records=4`
  - `python -c "import actentra; print('SDIST_OK:', actentra.__version__, actentra.bundled_policies_dir().exists())"` -> `SDIST_OK: 0.1.0a1 True`

---

## 4. Static Analysis & Full Test Suite (Windows 11)

| Command | Result |
|---|---|
| `uv run --offline --no-sync ruff check core executors gateway sdk cli tests examples setup.py` | Passed (`All checks passed!`) |
| `uv run --offline --no-sync mypy` | Passed (`Success: no issues found in 44 source files`) |
| `uv run --offline --no-sync pytest -o addopts= -q -rs` | **442 passed, 15 skipped** in `257.04s` |

### Skipped Tests Breakdown (15 total — Not Counted as Passed)
- **7 skips** (`WinError 10013` loopback socket restriction in sandbox): `test_developer_usability.py:405` (`gateway_http_example.py`), `test_http_executor.py:185,247`, `test_phase3_remote_gateway_security.py:429,514,941`, `test_phase4_mtls_principal_binding.py:473`.
- **4 skips** (Windows OS/sandbox symlink & junction privilege): `test_fs_executor.py:191,211`, `test_phase3_fs_race_confinement.py:301`, `test_posix_fs_security.py:65` (2 parametrized cases).
- **3 skips** (POSIX-only `dir_fd` / `O_NOFOLLOW` / `mkfifo` tests on Windows): `test_posix_fs_security.py:150,226,267`.

---

## 5. Cross-Platform CI & Limitations

- **GitHub Actions (Ubuntu, macOS, Windows):** `.github/workflows/ci.yml` runs on `push` / `pull_request` to `main`. Cross-platform CI for `release/0.1.0-rc1` is triggered upon opening the PR targeting `main` and must pass on all 3 OSes prior to tagging or publishing `0.1.0a1`.
- **External LLM Execution:** Live Ollama / OpenAI-compatible model runs were not re-executed in this offline validation pass; `real_agent_demo` was verified using `ScriptedToolProposalModel`.
