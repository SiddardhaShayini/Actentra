# Actentra Policy Templates

Generate a workspace-scoped policy for your current directory on any OS (Windows, Linux, or macOS):

```powershell
actentra init --workspace .
actentra policy check actentra.policy.yaml
```

## Available Templates

| File | Purpose | Notes |
|---|---|---|
| [`starter.yaml`](starter.yaml) | Reference starter policy (`local-v1`) | Uses `path:C:/work/**` as a placeholder path (preserved for regression/test compatibility). Use `actentra init --workspace .` for a policy scoped to your actual directory. |
| [`agent_taint_guard.yaml`](agent_taint_guard.yaml) | AI agent taint & egress guard | Denies `privilege-escalation`, blocks `http.*` when `taint: untrusted`, asks on `destructive` actions, and allows `http.get` to `https://api.example.com/**`. |
| [`sqlite_readonly.yaml`](sqlite_readonly.yaml) | Read-only SQLite query policy | Denies `destructive` SQL and allows `sql.execute` with `verb: read`. |

Validate any template with:

```powershell
actentra policy check policies/examples/agent_taint_guard.yaml
actentra policy check policies/examples/sqlite_readonly.yaml
```
