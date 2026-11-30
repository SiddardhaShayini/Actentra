# Policy Reference

Actentra policies are declarative YAML documents (`version: 1`) evaluated deterministically by `PolicyEngine` (`core/actentra_core/policy.py`).

---

## 1. Verdicts & Deny-Overrides Precedence

Every matching rule produces a `Verdict`. When multiple rules match the same action, Actentra resolves conflicts using **strict deny-overrides precedence**:

```
DENY > HOLD > ASK > ALLOW_WITH_CONSTRAINTS > ALLOW
```

| Verdict | Behavior |
|---|---|
| `deny` | Blocks execution immediately (`ActionBlockedError` when `raise_on_blocked=True`, or `allowed=False`). |
| `hold` | Places the action on hold (blocks execution; requires policy/operator intervention). |
| `ask` | Requires explicit human/harness approval bound to the exact `canonical_hash` before execution. Without approval, execution is blocked. |
| `allow_with_constraints` | Permits execution only when attached `constraints` (e.g., `require_postcondition: true`, `postcondition: digest_match`) are satisfied. |
| `allow` | Permits execution (subject to rate limits, budgets, warrants, and any attached `constraints`). |

If **no rule matches**, Actentra applies `defaults.verdict`, which **must** fail closed (`deny` or `hold`). Setting `defaults.verdict: allow` raises `PolicyValidationError`.

---

## 2. Top-Level Structure

```yaml
version: 1
policy_id: my-policy-v1
mode: enforce # or "shadow" (logs would-be verdicts without blocking)

defaults:
  verdict: deny
  reason: "Denied by default policy"

limits:
  - id: session-rate
    scope: session # session | principal | global
    max_actions_per_minute: 60

budgets:
  max_actions: 200
  max_external_calls: 20
  max_write_bytes: 10485760
  principal_max_actions: 500
  on_exceeded: ask # deny | hold | ask

rules:
  - id: allow-workspace-reads
    match:
      tool: fs.read
      verb: read
      resource: "path:/path/to/workspace/**"
    verdict: allow
    reason: "Allow reading files in workspace"
```

---

## 3. Rule Matching (`match`)

All specified fields inside `match` must match (logical `AND`). `match` must contain at least one field:

| Field | Type | Matching Semantics |
|---|---|---|
| `tool` | `string` | Case-insensitive `fnmatch` glob against `action.tool` (e.g., `"fs.*"`, `"http.get"`). |
| `verb` | `string` or `list[string]` | Exact match against `action.verb` (`read`, `write`, `delete`, `exec`, `network`, `admin`, `other`). |
| `resource` | `string` | Segment-aware glob (`**` = any depth, `*` = single segment, `?` = single char) against canonicalized `action.resource`. |
| `agent_id` | `string` | `fnmatch` glob against `agent.id`. |
| `taint` | `trusted \| untrusted \| unknown` | Exact match against `envelope.max_taint` (inherited from session/principal taint or `ProvenanceItem`). |
| `risk_any` | `list[string]` | Matches if **any** listed tag is in `assess_risk(envelope)`. |
| `risk_all` | `list[string]` | Matches if **all** listed tags are in `assess_risk(envelope)`. |

### Automatic Risk Tags (`assess_risk`)

Actentra deterministically assigns risk tags before policy evaluation:
- `destructive`: `verb == "delete"`, `tool` ending in `.delete`/`.remove`, `verb == "exec"`, or destructive SQL (`DROP`, `TRUNCATE`, `DELETE FROM`, `ALTER TABLE`, `UPDATE ... SET`).
- `irreversible`: `verb == "delete"`, `.delete`/`.remove`, `DROP`, `TRUNCATE`.
- `privilege-escalation`: `verb` in `("admin", "exec")`, `tool` starting with `shell.`/`proc.`/`iam.`, or sensitive paths (`.env`, `.ssh`, `id_rsa`, `id_ed25519`, `credentials`, `secrets`, `system32`, `.git/config`).
- `external-egress`: `verb == "network"` or `tool` starting with `http.`/`net.`/`email.`/`webhook.`.
- `pii-touching`: parameter/resource hints (`ssn`, `password`, `secret`, `token`, `api_key`, `credit_card`, `aadhaar`, `pan_number`).
- `financial`: hints (`transfer`, `refund`, `payout`, `invoice`, `charge`, `payment`, `wire`).
- `bulk`: `params.recursive` is truthy, `len(params.targets) > 10`, or `DELETE FROM` without `WHERE`.
- `untrusted-provenance`: `envelope.max_taint == "untrusted"`.

---

## 4. Resource Scopes & Portability

- **Filesystem (`path:`):** Always generate canonical path strings with `path_resource(path, workspace_root=workspace)` or `actentra init --workspace .`.
  - `path:/abs/workspace/*` matches only direct children of `/abs/workspace`.
  - `path:/abs/workspace/**` matches all descendants at any depth.
  - Avoid hardcoded OS-specific paths like `C:/work/**` in shared policies; generate policies dynamically or via `actentra init --workspace <dir>`.
- **HTTP/HTTPS:** Use URL patterns like `"https://api.example.com/**"`.
- **SQLite:** Use `"sqlite:///..."` or `"sqlite:///**"` (paired with `ScopedSQLiteExecutor` table allowlists).
- **Custom / MCP tools:** Use `"tool:<name>"` or `"mcp:<name>"`.

---

## 5. Avoiding Overly Broad Permissions

1. **Never omit both `tool` and `resource` on `allow` / `ask` rules.**
2. **Scope `fs.*` rules to a dedicated workspace directory**, never `/` or `C:\`.
3. **Always pair `http.*` allow rules with a `deny` rule for `taint: untrusted`** to block prompt-injection exfiltration.
4. **Always deny `risk_any: [privilege-escalation]`** unless explicitly required and gated by `ask`.
5. **Run `actentra policy check <file.yaml>`** to catch lint warnings (e.g., wildcard `tool: "*"` without `resource`, missing `limits`, shadowed rules, or `shadow` mode).

---

## 6. Policy Validation Errors (`PolicyValidationError`)

Invalid policies fail closed at load time (`load_policy_yaml`, `load_policy_file`, `Boundary.from_yaml`, `Boundary.from_files`, `actentra policy check`) with descriptive `PolicyValidationError` messages, such as:
- `Unknown keys in policy root: [...]` (strict schema; typos are rejected)
- `Unsupported policy version: ... (expected 1)`
- `defaults.verdict must fail closed ('deny' or 'hold')`
- `rules[0].match must be a non-empty mapping`
- `rules[0].id must be non-empty and unique`
- `YAML syntax error: ...`

When reloading a policy via `PolicyStore.reload_yaml` / `reload_file`, a `PolicyValidationError` leaves the last-known-good policy active.
