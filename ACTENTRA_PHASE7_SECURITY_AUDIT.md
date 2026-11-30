# Actentra Phase 7: Independent Security Assurance Audit (`0.1.0-rc1`)

**Assessment Date:** 2026-11-30  
**Target Branch / Commit:** `release/0.1.0-rc1` (`bb8a43e`), built from `main` (`29c5727`)  
**Audit Branch:** `security/0.1.0-rc1`  
**Candidate Version:** `actentra==0.1.0a1`  
**Audit Host:** Windows 11 (`amd64`), Python `3.12.12`  
**Source Modifications Made During Audit:** **None** (zero production or test source files modified)

---

## 1. Candidate Scope & Artifacts

- **Wheel:** `actentra-0.1.0a1-py3-none-any.whl` — SHA-256 `097E51A2AF1C37BF46F127C4212D196737A0438E940956A4734A8A1D46A264BF`
- **Source Distribution:** `actentra-0.1.0a1.tar.gz` — SHA-256 `5789B6D75E6755C44B3CBB73112270511BAF227496DAE98F817A7D3A60235FFF`
- **Runtime Dependencies:** `PyYAML>=6.0,<7.0` (`6.0.3`), `cryptography>=43.0` (`50.0.2`), `typer>=0.12,<1.0` (`0.29.1`)
- **Supported Executors:** `LocalFSExecutor` + `WorkspaceFileVerifier`, `ScopedHTTPExecutor`, `ScopedSQLiteExecutor`
- **Threat Model & Intended Boundary:** Local-first in-process deterministic execution boundary (`ACTENTRA_SECURITY_MODEL.md`). Protects mediated tool calls against policy violations, untrusted taint propagation, unapproved `ASK` actions, SSRF/DNS rebinding, SQL injection/unauthorized tables, workspace escapes, lying executors, and local receipt tampering. **Outside boundary:** OS/container sandboxing, protecting unmediated OS/network calls made directly by arbitrary in-process Python code, or defending against a compromised host administrator.

---

## 2. Independent Verification & Exploit Probes Executed

### A. Repository Security, Chaos, Property & Persistence Suites
Command: `uv run --offline --no-sync pytest -o addopts= -q -rs <22 security/chaos/property/persistence test modules>`
- **Result:** **227 passed, 10 skipped** in `109.19s`
- **Skipped (not counted as passed):**
  - 4 loopback socket tests (`WinError 10013` sandbox restriction)
  - 3 Windows symlink/junction privilege tests (`test_phase3_fs_race_confinement.py:301`, `test_posix_fs_security.py:65`)
  - 3 POSIX-only `dir_fd`/`O_NOFOLLOW`/`mkfifo` tests on Windows (`test_posix_fs_security.py:150,226,267`)

### B. Source Sink Scan
Scanned `core/`, `executors/`, `gateway/`, `sdk/`, `cli/` for `shell=True`, `yaml.load(`, `pickle`, `marshal`, `eval(`, `exec(`, `tempfile.mktemp`:
- **Result:** `0` unsafe invocations found (only doc comment match in `mcp_proxy.py:281`).

### C. Installed `0.1.0a1` Wheel Adversarial Probes (Clean Venv Outside Repository)
All 11 probe domains executed against a fresh build of `0.1.0a1` installed in an isolated venv outside `D:\Actentra`:

| Domain | Probe | Observed Result |
|---|---|---|
| **Identity & Auth** | `Bearer operator:attacker` with `enforce_strict_shared_token=True` | Blocked (`IdentitySecurityError`) |
| **Delegation** | `x-actentra-delegated-by: admin-principal` without grant | Ignored under shared token (`delegated_by=None`); blocked with `IdentitySecurityError` under `token_principals` (see `P7-04`) |
| **Secrets** | `SecretsBroker.redact(...)` on registered secret | Secret scrubbed (`[REDACTED]`) |
| **Filesystem** | `../outside.txt`, `file.txt:ads`, `CON` via `path_resource()` | Rejected (`CanonicalizationError`); `PROGRA~1` returned canonicalized path without rejecting (see `P7-01`) |
| **Network / SSRF** | `127.0.0.1`, `169.254.169.254`, `10.0.0.1`, `file:///etc/passwd`, `user:pass@example.com` | Blocked (`ExecutorError` / `CanonicalizationError`) |
| **SQLite** | Multi-statement `DROP`, `--` comment, `ATTACH`, `PRAGMA`, unauthorized table `secrets` | Blocked (`ExecutorError`) |
| **Approvals** | Param tampering after grant, single-use replay, TTL expiry (`0.05s`) | Blocked (`ActionBlockedError`) |
| **Warrants** | Finite-use (`max_uses=1`) replay & `WarrantRegistry(max_warrants=2)` capacity saturation | Blocked (`WarrantError`, fail-closed) |
| **Postconditions** | Lying `fs.write` executor returning `{"written": True}` without disk write | Refuted (`PostconditionFailedError`, `ACTENTRA_POSTCONDITION_REFUTED`) |
| **Receipts** | Direct SQLite `UPDATE receipts SET reason='TAMPERED' WHERE seq=1` | Detected (`verify_receipts(verify_envelopes=True).ok == False`) |
| **MCP & Budgets** | `> 2 MiB` JSON-RPC line (`serve_stdio`); `budgets.max_actions=1` exhaustion | Rejected (`exceeds 2 MiB limit`); blocked (`ACTENTRA_BUDGET_EXCEEDED`) |

---

## 3. Independent Verdict & Release Gate Assessment

- **Security Verdict:** **Suitable only for restricted controlled pilots.**
  - Core enforcement invariants (I1–I16), identity/mTLS hardening, warrant fail-closed saturation, approval hash binding, SSRF/SQLite defenses, postcondition verification, and receipt hash chaining held under independent probing of the installed `0.1.0a1` wheel.
  - **0 Critical** and **0 High** vulnerabilities were reproduced; **2 Medium** (`P7-01`, `P7-02`), **2 Low** (`P7-03`, `P7-04`), and **2 Informational** (`P7-05`, `P7-06`) items are documented in [ACTENTRA_PHASE7_FINDINGS.md](ACTENTRA_PHASE7_FINDINGS.md).
- **Why Unrestricted Production Is Not Recommended:**
  1. Actentra is an in-process Python boundary, not an OS/container sandbox.
  2. Linux/macOS real `dir_fd` symlink-race tests and Windows loopback/symlink tests skipped in this sandbox require 3-OS GitHub Actions / privileged POSIX verification.
  3. Medium items `P7-01` (8.3 short-name handling) and `P7-02` (unbounded `readline()` without `\n` in `serve_stdio`) should be remediated before a `0.1.0` GA release.
- **Public `v0.1.0` Release Gate Status:** **HELD (Do Not Publish Yet)**
  - Explicit release-owner approval has not been granted.
  - Phase 6 independent human developer testing remains pending human participation.
  - 3-OS GitHub Actions CI on `release/0.1.0-rc1` has not yet run on `main`.
  - Package version in `pyproject.toml` is `0.1.0a1` (alpha), not `0.1.0`.
