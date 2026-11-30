# Actentra Post-Release Maintenance & Security Policy

This document defines ongoing maintenance, compatibility verification, regression prevention, and versioning practices for Actentra.

---

## 1. Issue Triage & Monitoring

Incoming reports are categorized by severity and impact across:
- **Security & Boundary Integrity:** Identity/mTLS, policy evaluation, filesystem confinement, SSRF/DNS rebinding, SQLite authorizer, approvals/warrants, postconditions, receipt hash chains, MCP schema pinning. Security vulnerabilities always take priority over convenience features.
- **Compatibility & Packaging:** Python 3.12+ releases, Windows/Linux/macOS behavior, wheel/sdist contents, AI-agent frameworks, and MCP stdio servers.
- **Developer Experience & Docs:** Clear error codes (`ACTENTRA_*`), policy validation, examples, and documentation accuracy.

---

## 2. Regression Prevention Workflow

For every confirmed defect:
1. Reproduce the failure with a minimal standalone test case.
2. Identify the root cause without weakening existing invariants (I1–I16).
3. Add a permanent regression test in `tests/unit/` or `tests/integration/`.
4. Implement the minimal fix.
5. Run static analysis (`ruff`, `mypy`), security tests, the full `pytest` suite, and clean-venv wheel/sdist build checks.
6. Document changes in `CHANGELOG.md` and `ACTENTRA_MAINTENANCE_<VERSION>_REPORT.md` via a dedicated branch and Pull Request (never commit directly to `main`).

---

## 3. Versioning & Release Policy

- **Pre-1.0 Alpha (`0.1.0aN`):** Used while cross-platform/independent human testing and controlled-pilot hardening continue.
- **Semantic Versioning (Post-1.0):** `MAJOR.MINOR.PATCH` (patch for compatible bug/security fixes, minor for backward-compatible features, major with migration notes for breaking changes).
- **Publishing:** Tags matching `v<version>` in `pyproject.toml` trigger `.github/workflows/publish.yml` (verifies tag/version parity, runs `ruff`, `mypy`, `test_release_packaging.py`, builds wheel/sdist, and publishes to PyPI via Trusted Publishing).
