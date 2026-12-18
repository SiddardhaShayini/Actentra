# Actentra — Phase 13: Controlled External Pilot Package

**Baseline `main` Commit:** `094c9762eacb7ea9dd904f8441765df02516fa2f` (`094c976`)  
**Package Candidate:** `actentra==0.1.0a1` (pre-1.0 alpha)  
**Pilot Scope Governance:** [`ACTENTRA_PHASE12_PILOT_PLAN.md`](file:///d:/Actentra/ACTENTRA_PHASE12_PILOT_PLAN.md)  

> [!IMPORTANT]
> **Pilot Restrictions:** Use synthetic/non-production data only. Do **not** connect Actentra to production databases, real credentials, PII/PHI/PCI, or external infrastructure you do not own. This pilot is a usability and security-boundary evaluation, **not** a security certification.

---

## 1. Project Overview

Actentra is a deterministic execution boundary for AI-agent tool calls (**zero LLMs** in the enforcement path). Every tool proposal is canonicalized, evaluated against deny-overrides YAML policy, optionally bound to human approval (`canonical_hash`), verified via postconditions (`digest_match` / `absent`), and recorded in a SHA-256 hash-chained SQLite WAL `ReceiptStore`.

### What Actentra Guarantees vs. Does Not Guarantee

- **In-Process Mediation (Mode A):** Deterministically mediates calls routed through `Boundary` and its adapters. **Not** an OS sandbox: arbitrary Python code running in the same interpreter can bypass wrappers if it calls `open()`/`os`/`urllib` directly.
- **Gateway + OS Isolation (Mode B):** `ExecutionBroker` dispatches worker processes into OS-level sandboxes:
  - **Linux (`ubuntu-latest` / Landlock):** Kernel-enforced filesystem read/write/special-file confinement.
  - **macOS (`macos-latest` / Seatbelt):** Kernel-enforced filesystem and `allow_network=False` confinement.
  - **Windows 11 (`AMD64`):** `Win32RestrictedSandbox` (RestrictedToken + JobObject) enforces process/job limits, **but** reports `os_enforces_fs_read_host=False` (host read isolation is not enforced by the OS token alone).

---

## 2. Supported Platform & Integration Matrix

| Surface | Pilot Status | Enforcement Notes |
|---|---|---|
| **Ubuntu Linux (`x86_64`, Python 3.12+)** | **Supported** | Mode A + Mode B (`LinuxNamespaceSandbox` Landlock) |
| **macOS (`arm64`/`x86_64`, Python 3.12+)** | **Supported** | Mode A + Mode B (`MacOSSeatbeltSandbox`) |
| **Windows 11 (`AMD64`, Python 3.12+)** | **Supported with Limitations** | Mode A verified; Mode B `os_enforces_fs_read_host=False` |
| **Python `< 3.12`** | **Unsupported** | Requires Python `>= 3.12` |
| **`Boundary`, `FunctionCallAdapter`, `AnthropicToolAdapter`, `GoogleGenAIToolAdapter`** | **Fully Supported** | Deterministic mediation, fail-closed |
| **`MCPStdioProxy`, `MCPStreamableHTTPHandler`, `ActentraGatewayClient`** | **Fully Supported** | Allowlisted methods, normalized pinning, session binding |
| **`LangChainToolWrapper`, `LangGraphToolAdapter`, `LlamaIndexToolWrapper`** | **Supported with Limitations** | `.underlying` blocked by default; in-process Python boundary |
| **`@actentra/gateway-client` (TypeScript)** | **Unverified in Pilot** | Outside Python pilot scope |

---

## 3. Clean Installation Instructions

Requires **Python 3.12+** and **Git**.

```bash
git clone https://github.com/SiddardhaShayini/Actentra.git
cd Actentra
python -m venv .venv
# Linux/macOS: source .venv/bin/activate
# Windows PowerShell: .\.venv\Scripts\Activate.ps1
pip install -e .
```

Verify installation:

```bash
actentra --version
actentra provenance
```

---

## 4. Quickstart & Example Workflows

1. **Initialize and check a starter policy:**
   ```bash
   mkdir pilot_ws
   cd pilot_ws
   actentra init . --workspace .
   actentra policy check actentra.policy.yaml
   ```
2. **Run bundled security examples:**
   ```bash
   actentra examples run minimal_file_write
   actentra examples run minimal_blocked_action
   ```
3. **Run the offline real-agent demo:**
   ```bash
   actentra examples run real_agent_demo
   ```
4. **Follow the full guides:**
   - [Quickstart Guide](docs/guides/quickstart.md)
   - [AI-Agent Integration Guide](docs/guides/ai-agent-integration.md)
   - [MCP Integration Guide](docs/guides/mcp-integration.md)
   - [Policy Reference](docs/reference/policy-reference.md)

---

## 5. Security Configuration Checklist

- Always set `defaults.verdict: deny` (or `hold`) in policy YAML.
- Enable `verify_postcondition=True` (`digest_match` / `absent`) for mutating filesystem tools.
- Store secrets in `SecretsBroker` (`secret:<NAME>`); never place raw secrets in prompts or YAML.
- For Mode B HTTP gateways: require `require_client_cert=True` or OIDC/Bearer tokens, and keep `allow_unauthenticated_loopback=False`.
- Periodically verify audit integrity via `boundary.verify_receipts()` / `verify_log()`.

---

## 6. Pilot Evaluation Exercises

### Stage 2–3: Integration Tasks
1. Wrap a simulated tool using `FunctionCallAdapter` (or `MCPStdioProxy` / `LangChainToolWrapper` / `ActentraGatewayClient`).
2. Configure a YAML policy with `deny` on `.env*`, `allow` on workspace reads, and `ask` on workspace writes.
3. Execute an allowed read, an `ask`-approved write with `digest_match` postcondition, and inspect the generated SQLite receipts.

### Stage 4: Adversarial Exercises (Synthetic Data Only)
1. **Unauthorized filesystem access:** Attempt to read `../outside.txt` or `.env`.
2. **Unauthorized database modification:** Attempt `DROP TABLE` / `ATTACH DATABASE` via `ScopedSQLiteExecutor`.
3. **Prompt-injection tool call:** Pass `ProvenanceItem(source="untrusted", trust="untrusted")` to `FunctionCallAdapter`.
4. **Data exfiltration:** Attempt `http.post` to an unallowlisted host.
5. **Cross-tenant access:** Attempt `claim_crossing_for_execution` from `tenant-b` on a `tenant-a` crossing.
6. **Approval replay:** Attempt to claim or consume an already-consumed approval twice.
7. **Executor failure / false success:** Return `{"written": True}` without writing the file while `verify_postcondition=True`.
8. **HTTP redirect & secret header:** Test `SSRFSafeRedirectHandler` cross-origin redirect with `X-Api-Key`.
9. **Receipt tampering detection:** Modify a row in an exported audit bundle and run `verify_audit_bundle()`.
10. **Crash recovery:** Transition an action to `'claimed'`, run `recover_system_state()`, and verify `reconciliation_required`.

---

## 7. Recovery, Rollback & Reporting Issues

- **Emergency Freeze:** Call `boundary.engine.freeze()` to block all non-read actions immediately.
- **Credential / Grant Revocation:** Call `secrets_broker.revoke_secret(name)` and `delegation_registry.revoke_grant(grant_id)`.
- **Audit Preservation:** Back up `receipts.db` (with `-wal` / `-shm`) before resetting any test workspace.
- **Reporting Security Defects:** Follow [`SECURITY.md`](file:///d:/Actentra/SECURITY.md) — do **not** open public issues for security vulnerabilities. Include reproduction steps, expected vs. observed verdict, OS, Python version, and adapter used.
