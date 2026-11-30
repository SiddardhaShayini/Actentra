# Actentra `0.1.0a1` Release Checklist

- [x] Phases 1–4 merged into `main` (`29c5727`).
- [x] Release candidate branch `release/0.1.0-rc1` created without overwriting `0.1.0a0`.
- [x] Version parity verified (`0.1.0a1` in `pyproject.toml`, `core/actentra_core/version.py`, `CHANGELOG.md`).
- [x] Wheel (`.whl`) and sdist (`.tar.gz`) built cleanly; SHA-256 checksums recorded in [ACTENTRA_RELEASE_CANDIDATE_REPORT.md](ACTENTRA_RELEASE_CANDIDATE_REPORT.md).
- [x] Distribution contents audited (`0` secrets, `0` `.db`/`.env`/`.git`/`__pycache__` files).
- [x] Clean-venv wheel install and sdist install verified outside the repository.
- [x] Bundled docs, policies, CLI entry points, SDK imports, and 8 non-socket examples verified from clean venvs.
- [x] `ruff` (`All checks passed!`), `mypy` (`44 source files`), and full `pytest` (`442 passed, 15 skipped`) passed locally on Windows 11.
- [ ] Open PR from `release/0.1.0-rc1` -> `main` and verify GitHub Actions 3-OS CI (`ubuntu-latest`, `macos-latest`, `windows-latest`) passes.
- [ ] Human review & merge of PR (do not self-merge).
- [ ] Tag `v0.1.0a1` and publish via `.github/workflows/publish.yml` (Trusted Publishing) only after CI and review sign-off.
