# Actentra Phase 6: Independent Developer Testing Report (`0.1.0-rc1`)

**Date:** 2026-11-30  
**Testing Branch:** `testing/0.1.0-rc1`  
**Frozen Candidate:** `actentra==0.1.0a1` (`release/0.1.0-rc1` at `bb8a43e`, built from `main` `29c5727`)  
**Status:** **PENDING HUMAN TESTER PARTICIPATION** (Testing kit & internal dry-run complete; zero external human testers executed in this automated session)

---

## 1. Honest Status & Acceptance Criteria Gap

This automated session cannot recruit or observe external human developers. Accordingly:
- **Completed:** The frozen candidate artifacts, checksums, tester consent/collection protocol, and unassisted Scenarios A–H are prepared in [ACTENTRA_PHASE6_TESTING_PLAN.md](ACTENTRA_PHASE6_TESTING_PLAN.md), and an **internal automated dry-run** of Scenarios A–F and H was executed against the `0.1.0a1` wheel in a clean isolated virtual environment outside the repository.
- **Not Completed (Open):** Live participation by independent human testers across Windows, Linux, and macOS (recording actual time-to-first-execution, unassisted stumbling points, documentation clarity scores, and Test G security comprehension answers).

---

## 2. Frozen Candidate Package Used

| Artifact | SHA-256 Checksum (Phase 5 `release/0.1.0-rc1`) |
|---|---|
| `actentra-0.1.0a1-py3-none-any.whl` | `097E51A2AF1C37BF46F127C4212D196737A0438E940956A4734A8A1D46A264BF` |
| `actentra-0.1.0a1.tar.gz` | `5789B6D75E6755C44B3CBB73112270511BAF227496DAE98F817A7D3A60235FFF` |

No Actentra source code was modified during Phase 6.

---

## 3. Internal Clean-Venv Dry-Run Results (Not a Substitute for Human Testing)

**Environment:** Windows 11 (`amd64`), Python `3.12.12`, isolated venv outside `D:\Actentra`, installed from `actentra-0.1.0a1-py3-none-any.whl`:

| Scenario | Automated Dry-Run Check | Observed Output |
|---|---|---|
| **Test A / B (Install & Init)** | `actentra --version`, `actentra init`, `actentra policy check actentra.policy.yaml --json` | `actentra 0.1.0a1`; starter policy scoped to working dir; `{"ok": true, "policy_id": "local-default", "rules": 6, "limits": 1, "warnings": []}` (`exit 0`). |
| **Test C / D (Policy, ALLOW/DENY/ASK, Approvals, Receipts)** | `actentra examples run policy_approvals_receipts` | Caught `PolicyValidationError` on `defaults.verdict: allow`; dry-run predicted `allow`/`deny`/`ask`; `ASK` held before approval and verified (`verified=True`, `ok=True, records=6`) after `grant_approval`. |
| **Test E (Agent Integration)** | `actentra examples run minimal_agent_integration` | Allowed `notes.txt`, denied `.env`, held `output/report.txt`, approved by hash, verified `digest_match`, `Hash-chain integrity: ok=True, records=6`. |
| **Test F (MCP Integration)** | `actentra examples run mcp_stdio_example` | Pinned `tools/list`, allowed `notes.txt`, blocked `.env` (`ACTENTRA_POLICY_DENIED`), blocked tampered tool (`ACTENTRA_MCP_TOOL_POISONED`), `Hash-chain integrity: ok=True, records=4`. |
| **Test H (Troubleshooting Errors)** | `policy check bad.yaml --json`, `dry-run` unmatched path `--json`, `dry-run` bad `--params` JSON | Emitted `ACTENTRA_POLICY_INVALID`, `ACTENTRA_POLICY_DEFAULT_DENY`, and `ACTENTRA_INVALID_PARAMS_JSON` with `next_step` hints (`exit 1`). |

---

## 4. Next Steps for Human Review & Execution

1. Distribute `actentra-0.1.0a1-py3-none-any.whl`, `actentra-0.1.0a1.tar.gz`, and [ACTENTRA_PHASE6_TESTING_PLAN.md](ACTENTRA_PHASE6_TESTING_PLAN.md) to 3–5 independent testers across Windows, Linux, and macOS.
2. Record anonymized tester evidence using the YAML template in `ACTENTRA_PHASE6_TESTING_PLAN.md` (with explicit consent and zero secrets).
3. If testers uncover defects, open a separate remediation branch off `main`, fix and add regression tests, and cut `release/0.1.0-rc2` before publishing `0.1.0a1`.
