# Actentra Phase 6: Independent Developer Testing Plan (`0.1.0-rc1`)

**Date:** 2026-11-30  
**Testing Branch:** `testing/0.1.0-rc1`  
**Frozen Release Candidate:** `actentra==0.1.0a1` (`release/0.1.0-rc1`, commit `bb8a43e`, built from `main` `29c5727`)  

---

## 1. Frozen Candidate Package & Checksums

Testers **must** install the exact `0.1.0a1` artifacts below (do not substitute a newer development build or editable source checkout):

| Artifact | SHA-256 Checksum |
|---|---|
| `actentra-0.1.0a1-py3-none-any.whl` | `097E51A2AF1C37BF46F127C4212D196737A0438E940956A4734A8A1D46A264BF` |
| `actentra-0.1.0a1.tar.gz` | `5789B6D75E6755C44B3CBB73112270511BAF227496DAE98F817A7D3A60235FFF` |

### Clean Installation Instructions for Testers
```powershell
python -m venv actentra-test-venv
# Windows: actentra-test-venv\Scripts\activate
# Linux/macOS: source actentra-test-venv/bin/activate
pip install actentra-0.1.0a1-py3-none-any.whl
actentra --version
actentra provenance
```

---

## 2. Independent Tester Selection Criteria & Consent

- **Inclusion Criteria:** Developers who have **not** contributed to Actentra and have **not** authored its documentation, spanning:
  - Varied Python experience (junior to senior).
  - Varied AI-agent / MCP integration experience.
  - Multiple operating systems (Windows, Ubuntu/Debian Linux, macOS).
- **Consent & Data Hygiene:**
  - Obtain explicit tester consent before retaining terminal logs, OS/Python versions, or timing metrics.
  - **Do not** collect or store API keys, tokens, credentials, secrets, or private project data.

---

## 3. Unassisted Testing Scenarios (Tests A–H)

Testers should complete each task using only the bundled documentation (`actentra docs list`, `actentra docs show quickstart`, `policy-reference`, `cli-reference`, `mcp-integration`, `troubleshooting`) without step-by-step author assistance:

- **Test A — Installation:** Create a clean Python 3.12+ virtual environment, install the candidate wheel (or sdist), and verify `actentra --version` and `actentra provenance`.
- **Test B — First-Use Experience:** Follow `actentra docs show quickstart`, run `actentra init --workspace .`, and inspect bundled examples (`actentra examples list`).
- **Test C — Policy Understanding:** Create and validate a YAML policy with `actentra policy check`, and observe `ALLOW`, `DENY`, and `ASK` outcomes (via `actentra dry-run` and Python `Boundary.run`).
- **Test D — Approval Workflow:** Trigger an `ASK` verdict, observe that execution is held/blocked before approval, grant approval (`grant_approval(canonical_hash=...)` or `approval_callback`), execute, and inspect the resulting receipt (`inspect_crossing`, `verify_receipts`).
- **Test E — Agent Integration:** Integrate Actentra into a minimal Python agent loop (or run & adapt `minimal_agent_integration` / `agent_function_calling`), separating model-proposed actions from Actentra-authorized execution.
- **Test F — MCP Integration:** Follow `actentra docs show mcp-integration` and run `actentra examples run mcp_stdio_example`.
- **Test G — Security Understanding:** Without reading source internals, answer in 3–5 sentences: (1) What Actentra protects, (2) What Actentra does **not** protect, and (3) Where its execution boundary applies.
- **Test H — Troubleshooting:** Intentionally introduce configuration errors (e.g., `defaults: {verdict: allow}`, an unmatched resource path, or an invalid `--params` JSON in `dry-run`), and resolve them using the error messages / `ACTENTRA_*` error codes and `troubleshooting` docs.

---

## 4. Evidence Collection Template (Per Tester)

```yaml
tester_id: "T-01" # anonymized
consent_recorded: true
os: "" # e.g. Ubuntu 24.04 / macOS 15 / Windows 11
python_version: "" # e.g. 3.12.8
python_experience: "" # junior | intermediate | senior
agent_experience: "" # none | basic | experienced
install_result: "" # pass | fail
time_to_first_execution_minutes: null
documentation_clarity_1_to_5: null
failed_commands: []
error_messages_seen: []
confusing_concepts: []
integration_issues: []
missing_documentation: []
security_misunderstandings: []
suggestions: []
```
