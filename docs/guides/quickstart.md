# Actentra Installation & Quickstart Guide

Get started with Actentra in under 5 minutes — verified installation, local `Boundary`, policy configuration, executor registration, authorized vs. blocked actions, postcondition verification, and receipt inspection.

---

## 1. Installation

Requires **Python 3.12+**.

```powershell
pip install actentra
```

Or with `uv`:

```powershell
uv add actentra
```

### From a local clone (for development)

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

Verify installation:

```powershell
actentra --help
actentra --version
actentra provenance
python -c "import actentra; from actentra import Boundary, path_resource; print('Actentra ready:', actentra.__version__)"
```

Access bundled runnable examples and docs directly from an installed wheel (without cloning the repository):

```powershell
actentra examples list
actentra examples run minimal_file_write
actentra examples run minimal_blocked_action
actentra examples export ./actentra-examples
actentra docs list
actentra docs show quickstart
```

---

## 2. Complete Local Python Workflow (ALLOW, DENY, ASK, Verification & Receipt)

The example below walks through the full first-use workflow using only Actentra's public SDK (`actentra`):
1. Define a fail-closed YAML policy with `ALLOW`, `DENY`, and `ASK` rules.
2. Create a `Boundary` with `workspace_root` (automatically registering `LocalFSExecutor` and `WorkspaceFileVerifier`).
3. Observe `ALLOW` (reading a workspace file), `DENY` (blocking `.env`), and `ASK` (blocked without approval, then executed & digest-verified after `grant_approval`).
4. Inspect the resulting receipt and verify the SQLite SHA-256 hash chain.

```python
from pathlib import Path
from actentra import ActionBlockedError, Boundary, path_resource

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

# 1. Create a local Boundary (automatically registers fs.* executors and WorkspaceFileVerifier)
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

For interactive terminal prompts on `ASK` rules, pass `approval_callback=cli_approval_prompt` to `Boundary.from_yaml(...)`.

You can also register additional built-in executors on any `Boundary`:
- `boundary.register_fs(workspace_root)` — `fs.list`, `fs.read`, `fs.write`, `fs.delete` + `WorkspaceFileVerifier`
- `boundary.register_sqlite(db_path)` — `sql.execute` (single-statement, authorizer-enforced)
- `boundary.register_http(allowed_hosts=[...])` — `http.get`, `http.post`, `http.request` (SSRF & DNS-rebinding defended)
- `boundary.register_executor("my.tool", fn)` — custom `Callable[[ActionEnvelope, Decision], Any]`

See runnable scripts bundled with the package (`actentra examples list`) and in [`examples/`](../../examples/):
- [`examples/minimal_file_write.py`](../../examples/minimal_file_write.py)
- [`examples/minimal_blocked_action.py`](../../examples/minimal_blocked_action.py)
- [`examples/agent_function_calling.py`](../../examples/agent_function_calling.py)
- [`examples/real_agent_demo/run_demo.py`](../../examples/real_agent_demo/run_demo.py)

---

## 3. CLI Policy Check, Dry-Run, & Log Verification

```powershell
# Generate a starter policy scoped to your current workspace
actentra init --workspace .
actentra policy check actentra.policy.yaml

# Compute canonical path resources for the current workspace and simulate allow vs. deny
python -c "from actentra import path_resource; print(path_resource('notes.txt'))"
actentra dry-run -p actentra.policy.yaml -t fs.read -r "<printed-path-resource-for-notes>" -v read

python -c "from actentra import path_resource; print(path_resource('.env'))"
actentra dry-run -p actentra.policy.yaml -t fs.read -r "<printed-path-resource-for-env>" -v read

# Verify SQLite hash-chain & envelope integrity
actentra verify-log receipts.db -e
```

---

## 4. Next Steps

- [AI-Agent Integration Guide](ai-agent-integration.md) — `FunctionCallAdapter`, `LangChainToolWrapper`, and `MCPStdioProxy`.
- [Developer Guide](developer-guide.md) — Custom executors, policies, approvals, and error handling.
- [Deployment Guide](deployment.md) — Remote gateway with TLS/mTLS, checkpoints, and controlled-pilot restrictions.
- [Formal Security Model](../../ACTENTRA_SECURITY_MODEL.md) — Complete security contract and trust boundaries.
