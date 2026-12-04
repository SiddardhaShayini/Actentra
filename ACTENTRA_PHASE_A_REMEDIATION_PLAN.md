# Actentra — Phase A Security Remediation Plan

**Target Findings:** `F-02`, `F-08`, `F-05`  
**Scope:** Planning and investigation only (no source files modified).  
**Baseline Verified:** Branch `fix/adapter-postcondition-propagation` (`c270a6d`), Python 3.12.12 on Windows 11 (`465` tests collected, `456 passed, 9 skipped`).

---

## Executive Summary & Recommended Implementation Order

| Order | Finding | Summary of Architectural Correction | Primary Risk |
|---|---|---|---|
| **1** | **F-08** | Harden `_default_resource_extractor` & `default_mcp_tool_mapper`; fail closed (`ActionBlockedError` / `EnvelopeError`) when mutating/network/exec tools lack a recognizable resource and no `resource_fn` is provided. | Existing tools with non-standard arg names (`filename`, `cmd`, `input`) that previously fell back to `tool:<name>`. |
| **2** | **F-05** | Enable verifier-aware automatic postcondition verification (`verify_postcondition` / `auto_default_postcondition`) for **mutating `path:` operations** in adapters/proxy when `boundary.verifier is not None`, while preserving explicit opt-out and non-`path:` compatibility. | Existing `write`/`delete` tests or apps with `WorkspaceFileVerifier` attached where tools use non-`content` params (e.g. `data`, `patch`) or intentionally mock no-op writes. |
| **3** | **F-02** | Remove `crossings:approve`, `crossings:execute`, and `system:admin` from unauthenticated `DEFAULT_LOOPBACK_SCOPES`; require explicit auth token/mTLS for approvals, execution, and freeze/unfreeze on loopback unless an explicit dev opt-in (`--unsafe-unauthenticated-loopback` / `allow_unauthenticated_loopback=True`) is enabled. | Existing unit tests (`test_http_service.py`) and local-dev workflows that call `/approve` or `/execute` on `127.0.0.1` with `auth_token=None`. |

**Rationale for Order:** `F-08` is self-contained in adapters/mappers and immediately closes policy-bypass gaps; `F-05` builds on accurate resource extraction (`path:`) from `F-08` to know *when* `WorkspaceFileVerifier` applies; `F-02` touches HTTP gateway startup, `CallerContext`, and existing gateway test fixtures last so it can be rolled out cleanly with explicit test fixture updates.

---

## Finding F-02: Unauthenticated Loopback Approvals & Execution

### 1. Root Cause
When `ActentraHTTPServer` (`gateway/actentra_gateway/http_service.py:2139`) or `actentra serve` (`cli/actentra_cli/main.py:998`) is started on a loopback address (`127.0.0.1`, `::1`, `localhost`) in `DeploymentMode.LOCAL` without `auth_token` or `token_principals`, `resolve_http_caller_context()` (`core/actentra_core/identity.py:1886-1901`) classifies the caller as `PrincipalType.UNAUTHENTICATED_CALLER` (`authenticated=False`), **but** assigns `scopes=DEFAULT_LOOPBACK_SCOPES` (`core/actentra_core/identity.py:72-85`).  
`DEFAULT_LOOPBACK_SCOPES` includes `"crossings:approve"`, `"crossings:execute"`, `"crossings:claim"`, `"crossings:outcome"`, and `"system:admin"`. Furthermore:
- `CallerContext.is_trusted_operator` (`identity.py:883-890`) returns `True` if `"system:admin" in self.scopes`, **ignoring `self.authenticated`**.
- `CallerContext.is_approver` (`identity.py:893-901`) explicitly grants approval authority when `not self.authenticated and self.trust_domain == "local_loopback"` and `self.has_scope("crossings:approve")`.
- `ActentraHTTPHandler._authorize_route` (`http_service.py:285-313`) checks `caller_ctx.has_scope(scope)` without verifying `caller_ctx.authenticated`.

### 2. Reproducible Evidence
Executed via `.venv\Scripts\python.exe -c`:
```python
from actentra_core.identity import resolve_http_caller_context
ctx = resolve_http_caller_context(headers={}, remote_addr="127.0.0.1")
# Output: authenticated= False type= unauthenticated_caller approve= True execute= True
```

### 3. Affected Execution Pathways
1. `core/actentra_core/identity.py`: `DEFAULT_LOOPBACK_SCOPES`, `CallerContext.is_trusted_operator`, `CallerContext.is_approver`, `resolve_http_caller_context` (lines 1886-1901).
2. `gateway/actentra_gateway/http_service.py`:
   - `ActentraHTTPServer.__init__` (lines 2147-2260) — permits `auth_token=None` & `token_principals=None` on loopback in `LOCAL_DEV` / `LOCAL_TRUSTED`.
   - `ActentraHTTPHandler._authorize_route` (lines 285-313) — authorizes all `ROUTE_SCOPE_MATRIX` routes including `POST /v1/crossings/*/approve` and `POST /v1/crossings/*/execute`.
   - `POST /v1/freeze` and `POST /v1/unfreeze` (lines 1921-1970) — `if caller_ctx.authenticated and not caller_ctx.is_trusted_operator:` skips the operator check when `authenticated=False` (mitigated only because `system:freeze` is not in `DEFAULT_LOOPBACK_SCOPES`, unless `system:admin` triggers `is_trusted_operator`!).
3. `gateway/actentra_gateway/services.py`: `resolve_approval` (line 1407) and `execute_approved_crossing` (line 1502).
4. `cli/actentra_cli/main.py`: `serve_cmd` (line 998) defaults to `host="127.0.0.1"`, `auth_token=None`, `mode="local"`.

### 4. Backward-Compatibility Implications
- `tests/unit/test_http_service.py:46` (`test_http_service_endpoints_and_web_approval`) dispatches `POST /v1/crossings/{id}/approve` with `server_mock.auth_token = None` and asserts `200 OK`.
- Local developers running `actentra serve --policy ...` without `--token` currently rely on the Web Console (`/ui`) and `POST /v1/crossings/*/approve` working on `127.0.0.1` without configuring a token.

### 5. Proposed Architectural Correction (Smallest Safe Change)
1. **Separate read/propose loopback scopes from privileged mutating scopes in `identity.py`:**
   - Restrict `DEFAULT_LOOPBACK_SCOPES` to non-privileged read/propose scopes: `("crossings:propose", "crossings:read", "receipts:read", "policies:read", "sessions:read", "leases:read", "handoffs:read", "evidence:read")`.
   - Require `self.authenticated` in `CallerContext.is_trusted_operator` (remove unauthenticated `"system:admin"` bypass) and remove the unauthenticated `local_loopback` branch in `CallerContext.is_approver` unless an explicit dev-mode override is active.
2. **Explicit opt-in for unauthenticated loopback dev mode (`http_service.py` & `cli/main.py`):**
   - Add `allow_unauthenticated_loopback: bool = False` to `ActentraHTTPServer` / `create_http_server` (and `--unsafe-unauthenticated-loopback` to `actentra serve`, **prohibited** when `security_profile` is `CONTROLLED_PILOT` or `EXTERNAL_PRODUCTION`).
   - When `auth_token` / `token_principals` / `cert_principals` are all unset in `LOCAL` mode and `allow_unauthenticated_loopback=False`, `serve_cmd` can either auto-generate an ephemeral CSPRNG bearer token printed to stderr for the session, or `ActentraHTTPHandler` rejects `approve`/`execute`/`freeze`/`unfreeze`/`delegations` with `401/403` (`authentication_required`).
3. **Fix `freeze`/`unfreeze` (`http_service.py:1931, 1958`):** Change `if caller_ctx.authenticated and not caller_ctx.is_trusted_operator:` to `if not caller_ctx.is_trusted_operator:`.

### 6. Relevant Existing Tests & Adversarial Regression Tests
- **Existing:** `tests/unit/test_http_service.py`, `tests/unit/test_app_services.py`, `tests/unit/test_phase2_session_and_authorization.py`, `tests/unit/test_phase3_remote_gateway_security.py`, `tests/unit/test_security_review_remediations.py`.
- **New Adversarial Tests:**
  1. Unauthenticated `127.0.0.1` `POST /v1/crossings/{id}/approve` returns `403` when no auth is configured and `allow_unauthenticated_loopback=False`.
  2. Unauthenticated `127.0.0.1` `POST /v1/crossings/{id}/execute` returns `403`.
  3. Unauthenticated `127.0.0.1` `POST /v1/freeze` and `/v1/unfreeze` return `403`.
  4. Forged `CallerContext(authenticated=False, scopes=("system:admin",))` returns `is_trusted_operator == False` and `is_approver == False`.
  5. `SecurityProfile.CONTROLLED_PILOT` + `allow_unauthenticated_loopback=True` fails closed at `ActentraHTTPServer` startup.

### 7. Regression Risks
- Existing `test_http_service.py` tests that mock `auth_token = None` will fail unless updated to either pass an `auth_token` or opt into `allow_unauthenticated_loopback=True` for legacy dev tests.
- Web Console (`/ui`) in `actentra serve` without `--token` will need either the auto-generated session token or explicit `--unsafe-unauthenticated-loopback`.

### 8. Acceptance Criteria
- Zero unauthenticated HTTP requests (even from `127.0.0.1`) can approve, execute, freeze, or unfreeze by default.
- `CallerContext.is_trusted_operator` and `CallerContext.is_approver` never return `True` when `authenticated=False`.
- All existing and new HTTP gateway tests pass.

---

## Finding F-08: Default Resource Extraction & Policy Matching

### 1. Root Cause
- `sdk/python/actentra/adapters/function_calling.py:34-43` (`_default_resource_extractor`): Only inspects keys `("resource", "path", "file_path", "target_path", "filepath", "url", "endpoint")`. Any other argument name (e.g., `filename`, `file`, `dir`, `directory`, `target_file`, `uri`, `input`, `query`, `sql`, `command`, `cmd`) silently falls back to `f"tool:{fallback_tool}"`.
- `sdk/python/actentra/adapters/langchain.py:39-41` (`LangChainToolWrapper`): Reuses `_default_resource_extractor`. Additionally, single-string calls (`wrapper.invoke("/etc/passwd")`) are wrapped by `_normalize_args` into `{"input": "/etc/passwd"}`, which is not in the key list, yielding `tool:<name>`.
- `gateway/actentra_gateway/mcp_proxy.py:60-89` (`default_mcp_tool_mapper`): Inspects `("path", "file_path", "target_file", "directory", "dir")` (missing `filepath`, `filename`, `file`, `target_path`) and falls back to `f"mcp:{norm_name}"`.

### 2. Reproducible Evidence
Executed via `.venv\Scripts\python.exe -c`:
```python
# Policy denies resource: "path:**/.env", allows tool: "write_file", verb: "write"
a.execute_call({"name": "write_file", "arguments": {"filename": "C:/app/.env", "content": "SECRET=1"}})
# Output: {'role': 'tool', 'tool_call_id': 'call_default', 'content': 'wrote C:/app/.env', 'is_error': False}
```
The `path:**/.env` deny rule did not match because the extracted resource was `tool:write_file`.

### 3. Affected Execution Pathways
1. `FunctionCallAdapter.execute_call` (`sdk/python/actentra/adapters/function_calling.py:140-146`).
2. `LangChainToolWrapper.invoke` / `run` / `__call__` (`sdk/python/actentra/adapters/langchain.py:90-129`).
3. `MCPStdioProxy.handle_message` (`gateway/actentra_gateway/mcp_proxy.py:183`).

### 4. Backward-Compatibility Implications
- Tools with zero resource arguments (e.g., `get_time()`, `calc(a=1, b=2)`) legitimately use `tool:<name>` or `mcp:<name>`.
- Tools with `resource_fn` explicitly provided must continue to use `resource_fn(args)` unmodified.
- Changing `read` tools with `input` (e.g., `search(input="weather")`) to `path:weather` would break `CanonicalizationError` on non-path strings; therefore, `"input"` should **only** be treated as a path if it looks like a path or if the tool is a known filesystem tool/verb, OR `resource_fn` should be used.

### 5. Proposed Architectural Correction (Smallest Safe Change)
1. **Unify & expand recognized resource argument keys** in a shared helper (e.g., `extract_default_resource(args, tool_name, verb, prefix="tool")` in `function_calling.py`, reused by `langchain.py` and aligned in `mcp_proxy.py`):
   - Explicit resource: `("resource",)`
   - Filesystem path keys: `("path", "file_path", "target_path", "filepath", "target_file", "filename", "file", "directory", "dir", "dest", "destination")` -> `f"path:{val}"`
   - Network URL keys: `("url", "uri", "endpoint", "target_url")` -> `val`
   - SQL keys: `("query", "sql")` -> `str(args.get("database", "sqlite:///default.db"))`
   - Shell/exec keys: `("command", "cmd")` -> `f"exec:{val.strip().split()[0]}"` (or `f"{prefix}:{tool_name}"` if empty)
2. **Fail-closed option / strict resource extraction for ambiguous `path:`/`network` tools:**
   - Add `strict_resource_extraction: bool = True` (or enforce when `verb in ("write", "delete", "network")` and `tool` is a filesystem/http tool like `fs.*`, `write_file`, `read_file`, `http.*`) so that if a mutating/network tool is called **without** `resource_fn` and **no** recognized resource key is found in `args`, it fails closed (`ActionBlockedError` / error response) instead of silently falling back to `tool:<name>` and bypassing `path:`/`http:` policy rules.
   - For pure non-resource tools (`calc`, `get_status`, `verb == "read"`/`"other"` with no path/url args), `tool:<name>` / `mcp:<name>` remains supported.
3. **Custom `resource_fn`:** Always takes precedence when provided.

### 6. Relevant Existing Tests & Adversarial Regression Tests
- **Existing:** `tests/unit/test_adapters.py`, `tests/unit/test_mcp_proxy.py`, `tests/unit/test_adapter_postcondition_propagation.py`.
- **New Adversarial Tests:**
  1. `FunctionCallAdapter` with `write_file(filename="/app/.env", content="x")` triggers `path:**/.env` deny rule.
  2. `LangChainToolWrapper` with `file_path`, `filename`, and single-string `invoke("C:/app/.env")` (with `tool_name="write_file"`) triggers `path:**/.env` deny rule.
  3. `MCPStdioProxy` `tools/call` with `filename` or `filepath` triggers `path:**/.env` deny rule.
  4. Mutating filesystem/HTTP tool called with an unrecognized arg key (e.g. `target_location="/app/.env"`) without `resource_fn` fails closed instead of falling back to `tool:<name>`.
  5. Custom `resource_fn` overrides default extraction.
  6. Pure compute tool (`calc(a=1, b=2)`) still maps to `tool:calc` and succeeds.

### 7. Regression Risks
- Existing tests or user tools that pass `{"input": "some search query"}` to a `LangChainToolWrapper` must not be misclassified as `path:some search query` (which would fail `CanonicalizationError` for relative paths!). Only treat `"input"` as a path if it is an explicit path-like string or `tool` is a filesystem tool, or keep `"input"` out of generic path keys and instead fail closed on `fs.*` / `write_file` / `delete_file` without a path key.

### 8. Acceptance Criteria
- All 3 adapters (`FunctionCallAdapter`, `LangChainToolWrapper`, `MCPStdioProxy`) extract `path:` and URL resources consistently across all standard parameter names.
- Policy rules matching `path:**` cannot be bypassed by renaming `path` to `filename` or `filepath`.
- Custom `resource_fn` and `tool_mapper` continue to work without breaking changes.

---

## Finding F-05: Postcondition Verification Defaults

### 1. Root Cause
- `Boundary.execute()` (`sdk/python/actentra/boundary.py:822`) defaults `verify_postcondition: bool = False` and does **not** pass `auto_default_postcondition=True` (unlike `Boundary.run()` at line 1768).
- `FunctionCallAdapter.execute_call` (`function_calling.py:150-161`), `LangChainToolWrapper.invoke` (`langchain.py:108-119`), and `MCPStdioProxy.handle_message` (`mcp_proxy.py:242-252`) all call `self._boundary.execute(..., raise_on_postcondition_failure=True)` **without** `verify_postcondition=True`.
- Consequently, unless the matched policy rule explicitly sets `require_postcondition: true` or `postcondition: ...`, `effective_verify_postcondition` evaluates to `False` (`boundary.py:1217`), postcondition verification is skipped entirely, and a lying/buggy mutating tool returns success with `evidence_status="locally_observed"`.

### 2. Reproducible Evidence
Executed via `.venv\Scripts\python.exe -c`:
```python
# Boundary has WorkspaceFileVerifier(ws) attached; policy has allow rule without require_postcondition
res = adapter.execute_call({"name": "write_file", "arguments": {"path": str(ws/"ghost.txt"), "content": "hi"}})
# Output: adapter_res= {'role': 'tool', 'tool_call_id': 'call_default', 'content': 'ok (lied)', 'is_error': False}
# evidence_status= ['locally_observed', None]
```
The file `ghost.txt` was never created, yet `FunctionCallAdapter` returned `is_error: False`.

### 3. Affected Execution Pathways
1. `Boundary.execute()` (`sdk/python/actentra/boundary.py:809-849`).
2. `Boundary._execute_internal()` (`sdk/python/actentra/boundary.py:1210-1295, 1405-1709`).
3. `FunctionCallAdapter.execute_call()` (`sdk/python/actentra/adapters/function_calling.py:150-161`).
4. `LangChainToolWrapper.invoke()` (`sdk/python/actentra/adapters/langchain.py:108-119`).
5. `MCPStdioProxy.handle_message()` (`gateway/actentra_gateway/mcp_proxy.py:242-252`).

### 4. Backward-Compatibility Implications
Enabling `verify_postcondition=True` unconditionally for *all* calls would break:
1. **No verifier configured (`boundary.verifier is None`):** `Boundary._execute_internal` (line 1452) would record `status="unknown"` and raise `PostconditionFailedError` on every call!
2. **Non-`path:` resources (e.g., `http://...`, `sqlite:///...`, `tool:calc`):** `WorkspaceFileVerifier` only supports `path:` resources (`verifiers.py:55-58`) and returns `status="error"` for other schemes, which with `raise_on_postcondition_failure=True` would fail every HTTP/SQLite/compute call!
3. **Read-only operations (`verb == "read"`):** Reads do not mutate state and should not require postcondition mutation checks unless explicitly requested by policy/caller.
4. **Mutating `path:` writes without `params["content"]`:** `auto_default_postcondition` in `boundary.py:1248-1255` falls back to `effective_claim = "exists"` when `content` is absent (which works when `strict_postconditions=False`, and fails if `strict_postconditions=True`).

### 5. Proposed Architectural Correction (Smallest Safe Change)
1. **Verifier-aware automatic postcondition verification for mutating `path:` actions:**
   - In `FunctionCallAdapter.execute_call`, `LangChainToolWrapper.invoke`, and `MCPStdioProxy.handle_message` (and optionally via a `default_verify_mutating_paths: bool = True` or `Boundary.execute(..., auto_verify_if_configured: bool = ...)`):
   - When `verify_postcondition` is not explicitly set to `False` by the caller, and `boundary.verifier is not None`, and `verb in ("write", "delete")` and `resource.startswith("path:")`:
     - Enable `verify_postcondition=True` and `auto_default_postcondition=True` (so `write` with `content` uses `digest_match`, `write` without `content` uses `exists` unless `strict_postconditions=True`, and `delete` uses `absent`).
   - Keep `Boundary.execute()` direct API backward-compatible when `verify_postcondition` is omitted and `verifier is None`, or add an explicit `verify_postcondition: bool | None = None` ("auto when verifier supports mutating `path:` resource") so direct SDK callers also benefit safely without breaking `verifier=None` or `http://`/`sqlite:///` callers.
2. **When `verifier is None`:**
   - If caller or policy explicitly requested `verify_postcondition=True` / `require_postcondition=True`: preserve existing fail-closed behavior (`status="unknown"`, `PostconditionFailedError` if `raise_on_postcondition_failure=True`).
   - If neither caller nor policy requested it (`verify_postcondition=None` auto mode): do not fail; record `locally_observed`.
3. **When verification returns `unknown` / `error` / `refuted`:**
   - Preserve existing `Boundary._execute_internal` behavior: `status="unknown"` or `"failure"`, lifecycle `"unknown"` or `"failed"`, and raise `PostconditionFailedError` when `raise_on_postcondition_failure=True` (which adapters already pass).

### 6. Relevant Existing Tests & Adversarial Regression Tests
- **Existing:** `tests/unit/test_adapter_postcondition_propagation.py`, `tests/unit/test_gateway_postcondition_enforcement.py`, `tests/unit/test_security_finding_04_postconditions.py`, `tests/unit/test_phase5_execution_integrity.py`, `tests/unit/test_adapters.py`, `tests/unit/test_mcp_proxy.py`.
- **New Adversarial Tests:**
  1. `FunctionCallAdapter`, `LangChainToolWrapper`, and `MCPStdioProxy` with `WorkspaceFileVerifier` and a plain `verdict: allow` policy (no `require_postcondition: true`): lying `write_file` (file not created) and lying `delete_file` (file still exists) are **refuted** and return `is_error=True` / raise `PostconditionFailedError`.
  2. Same setup with `verb="read"` or `resource="tool:calc"` or `resource="https://example.com"` succeeds without spurious `WorkspaceFileVerifier` scheme errors.
  3. Same setup with `boundary.verifier = None` and plain `verdict: allow` policy succeeds (`locally_observed`) without breaking existing verifier-less setups.
  4. Explicit `verify_postcondition=True` with `verifier=None` still fails closed with `PostconditionFailedError` / `unknown`.

### 7. Regression Risks
- Existing tests in `test_adapters.py` or `test_mcp_proxy.py` that attach a `WorkspaceFileVerifier` while mocking `fs.write` (without actually writing the file to disk) would now be caught as `refuted` — which is the *intended* security behavior (any such mock tests must either write the file or omit `WorkspaceFileVerifier`).

### 8. Acceptance Criteria
- All mutating `path:` tool calls through `FunctionCallAdapter`, `LangChainToolWrapper`, and `MCPStdioProxy` are automatically postcondition-verified whenever `boundary.verifier` is configured, even if the policy rule omits `require_postcondition: true`.
- Read-only, compute, HTTP, and SQLite operations do not regress when `WorkspaceFileVerifier` is attached.
- Explicit policy/caller `require_postcondition: true` with `verifier=None` continues to fail closed.
