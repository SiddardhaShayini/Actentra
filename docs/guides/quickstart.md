# Actentra Installation & Quickstart Guide

Get up and running with Actentra in **10 minutes** — no need to read the full architecture first.

Actentra sits between your AI agent (untrusted proposals) and your tools (files, SQL, HTTP, shell). Every tool call passes through a `Boundary` that:
1. **Evaluates** the call against a fail-closed YAML policy (`ALLOW`, `DENY`, or `ASK`).
2. **Executes** the tool only when authorized, and optionally **verifies** the real-world result (postcondition).
3. **Records** a tamper-evident SHA-256 hash-chained receipt in SQLite.

---

## 1. Installation (1 minute)

Requires **Python 3.12+**.

```powershell
pip install actentra
```

Or with `uv`:

```powershell
uv add actentra
```

<details>
<summary>From a local clone (for development)</summary>

```powershell
git clone https://github.com/SiddardhaShayini/Actentra.git
cd Actentra

# Option A: using uv
uv sync --extra dev

# Option B: using pip in a virtual environment
python -m venv .venv
.venv\Scripts\activate
pip install -e ".[dev]"
```

</details>

Verify installation:

```powershell
actentra --version
python -c "import actentra; from actentra import Boundary, path_resource; print('Actentra ready:', actentra.__version__)"
```

---

## 2. Policy Verdicts: `ALLOW`, `DENY`, and `ASK` (2 minutes)

Actentra policies are **fail-closed**: if no rule matches, `defaults.verdict: deny` blocks the call.

| Verdict | What it means | What happens at runtime |
|---|---|---|
| `allow` | Safe, pre-authorized action (e.g., reading a workspace file). | Executes immediately. |
| `deny` | Forbidden action (e.g., reading `.env`, path traversal, shell commands). | Blocked before execution; raises `ActionBlockedError`. |
| `ask` | Sensitive/mutating action needing human or operator sign-off. | Blocked until approved via `approval_callback` or `boundary.grant_approval(canonical_hash=...)`. |

> **Why `canonical_hash`?** Approvals bind to the exact tool, verb, resource, and parameters (`canonical_hash`). Approving a write to `notes.txt` cannot be reused to overwrite `config.json`.

---

## 3. Execution vs. Verified Success (2 minutes)

A tool function returning `"ok"` does **not** prove the side effect actually happened. Actentra separates **execution** from **verified success**:

| State | `status` | `evidence_status` | Meaning |
|---|---|---|---|
| **Unverified execution** | `success` | `locally_observed` | Executor returned without raising, but no independent verifier checked the target state (`verify_postcondition=False`). |
| **Verified success** | `success` | `externally_verified` | Independent verifier (e.g., `WorkspaceFileVerifier`) confirmed the target state (`exists`, `absent`, or `digest_match`). |
| **Refuted postcondition** | `failure` | `locally_observed` | Executor ran, but the verifier proved the expected state does **not** hold (e.g., file missing or wrong content digest). |
| **Unknown / unverified** | `unknown` | `unknown` or `stale` | Executor ran, but verification was unavailable, errored, or inconclusive. |

When using agent adapters (`FunctionCallAdapter`, `LangChainToolWrapper`, `MCPStdioProxy`), refuted and unknown postconditions are **always** surfaced to the agent as explicit non-success errors — the executor's raw return value is never passed off as a verified success.

---

## 4. Complete 10-Minute Local Workflow (3 minutes)

The self-contained script below sets up a workspace, enforces `ALLOW`, `DENY`, and `ASK`, verifies a file write, and inspects the durable receipt:

```python
from pathlib import Path
from actentra import ActionBlockedError, Boundary, PostconditionFailedError, path_resource

workspace = Path("./workspace").resolve()
workspace.mkdir(exist_ok=True)
(workspace / "hello.txt").write_text("Readable workspace file.\n", encoding="utf-8")
(workspace / ".env").write_text("API_KEY=secret\n", encoding="utf-8")
ws = path_resource(workspace).removeprefix("path:")

POLICY_YAML = f"""
version: 1
policy_id: local-quickstart
mode: enforce

defaults:
  verdict: deny
  reason: "Denied by default policy"

rules:
  - id: deny-env-files
    match:
      resource: "**/.env*"
    verdict: deny
    reason: "Sensitive .env access denied"

  - id: allow-workspace-reads
    match:
      tool: fs.read
      verb: read
      resource: "path:{ws}/**"
    verdict: allow
    reason: "Allow workspace reads"

  - id: ask-workspace-writes
    match:
      tool: fs.write
      verb: write
      resource: "path:{ws}/**"
    verdict: ask
    reason: "Workspace writes require explicit approval"
"""

# 1. Create a local Boundary (registers fs.* executors and WorkspaceFileVerifier)
boundary = Boundary.from_yaml(
    policy_yaml=POLICY_YAML,
    receipts_db="receipts.db",
    workspace_root=workspace,
)

# 2. ALLOW: workspace read executes immediately
read_res = boundary.run(
    tool="fs.read",
    verb="read",
    resource=path_resource("hello.txt", workspace_root=workspace),
)
print("ALLOW:", read_res.verdict.value, read_res.allowed, repr(read_res.result))

# 3. DENY: sensitive .env read fails closed with ActionBlockedError
try:
    boundary.run(
        tool="fs.read",
        verb="read",
        resource=path_resource(".env", workspace_root=workspace),
    )
except ActionBlockedError as exc:
    print("DENY :", exc.decision.verdict.value, exc.decision.rule_id)

# 4. ASK: unapproved write is held/blocked; once approved by canonical_hash, it executes & verifies
write_target = path_resource("notes.txt", workspace_root=workspace)
write_params = {"content": "Hello from Actentra!\n", "create_parents": True}

held = boundary.run(
    tool="fs.write",
    verb="write",
    resource=write_target,
    params=write_params,
    raise_on_blocked=False,
)
print("ASK (held):", held.verdict.value, "allowed=", held.allowed)

boundary.grant_approval(canonical_hash=held.canonical_hash)
res = boundary.run(
    tool="fs.write",
    verb="write",
    resource=write_target,
    params=write_params,
    verify_postcondition=True,
    raise_on_postcondition_failure=True,
)
print("ASK (approved):", res.verdict.value, res.status, res.evidence_status, res.verified)

# 5. Inspect durable receipt & verify SQLite SHA-256 hash chain
receipt = boundary.inspect_crossing(res.crossing_id)
print("Lifecycle:", receipt.lifecycle_state, "Chain OK:", boundary.verify_receipts().ok)
```

---

## 5. Handling Errors and Approvals (2 minutes)

### Catching policy blocks and postcondition failures

```python
from actentra import ActionBlockedError, PostconditionFailedError

try:
    res = boundary.run(
        tool="fs.write",
        verb="write",
        resource=write_target,
        params=write_params,
        verify_postcondition=True,
        raise_on_postcondition_failure=True,
    )
except ActionBlockedError as exc:
    # Policy denied (DENY) or held for approval (ASK/HOLD)
    print(f"Blocked [{exc.decision.verdict.value}]: {exc.decision.reason}")
    print("Diagnostic:", exc.to_diagnostic())
except PostconditionFailedError as exc:
    # Execution ran, but verification was refuted or unknown
    print(f"Verification {exc.outcome_status}: {exc}")
    print("Summary:", exc.to_outcome_summary())
```

### Two ways to handle `ASK` approvals

1. **Interactive terminal prompt** — pass `approval_callback=cli_approval_prompt` to `Boundary.from_yaml(...)`.
2. **Programmatic / UI approval** — catch `ActionBlockedError` (or check `held.allowed is False` with `raise_on_blocked=False`), get operator confirmation, call `boundary.grant_approval(canonical_hash=...)`, and retry the exact same action.

### Minimal working agent example

Run the bundled minimal agent loop right away (no external API keys required):

```powershell
actentra examples run minimal_agent_integration
```

Or inspect [`examples/minimal_agent_integration.py`](../../examples/minimal_agent_integration.py), which shows an LLM proposing `ALLOW`, `DENY`, and `ASK` actions, operator approval by `canonical_hash`, postcondition verification, and receipt inspection.

For OpenAI function-calling, LangChain, and MCP integrations, see [`examples/agent_function_calling.py`](../../examples/agent_function_calling.py) and the [AI-Agent Integration Guide](ai-agent-integration.md).

---

## 6. CLI Quick Reference

```powershell
# Generate and validate a starter policy for the current directory
actentra init --workspace .
actentra policy check actentra.policy.yaml

# Simulate allow vs. deny before running an agent
python -c "from actentra import path_resource; print(path_resource('notes.txt'))"
actentra dry-run -p actentra.policy.yaml -t fs.read -r "<printed-path-resource>" -v read

# Verify SQLite hash-chain & envelope integrity
actentra verify-log receipts.db -e

# Browse bundled examples and docs
actentra examples list
actentra docs list
```

---

## 7. Next Steps

- [AI-Agent Integration Guide](ai-agent-integration.md) — `FunctionCallAdapter`, `LangChainToolWrapper`, and `MCPStdioProxy`.
- [Developer Guide](developer-guide.md) — Custom executors, policies, approvals, and error handling.
- [Deployment Guide](deployment.md) — Remote gateway with TLS/mTLS, checkpoints, and controlled-pilot restrictions.
- [Formal Security Model](../../ACTENTRA_SECURITY_MODEL.md) — Complete security contract and trust boundaries.
