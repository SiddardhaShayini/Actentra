# Actentra Phase 0 — Universal Adapter Contract (`AdapterContract v1`)

**Status:** Phase 0 Architecture Specification (Design Only — No Source Modifications)  
**Scope:** Versioned protocol-normalization boundary between external AI frameworks/transports and `actentra_core`.

---

## 1. Core Architectural Rule: No Fuzzy Parsing in the Security Core

`actentra_core` (`build_envelope()`, `canonicalize_json()`, `PolicyEngine.evaluate()`) **must never** accept or parse raw natural-language LLM output, markdown code fences, XML heuristics, or ambiguous tool-call text.

- Regex/heuristic parsers such as `parse_tool_calls_from_text()` in `examples/real_agent_demo/model_client.py#L20` are **explicitly out-of-core demo/client utilities**.
- Every adapter sits **outside** `actentra_core` and must emit a strictly typed, schema-validated `AdapterRequest v1` before `build_envelope()` is invoked.
- If an external payload is malformed, ambiguous, or fails schema validation, the adapter **must fail closed** before policy evaluation—never coercing invalid types to `{}` (fixing the current gaps in `FunctionCallAdapter.execute_call()` at `sdk/python/actentra/adapters/function_calling.py#L524` and `MCPStdioProxy.handle_message()` at `gateway/actentra_gateway/mcp_proxy.py#L176`).

---

## 2. Versioned Adapter Contract (`AdapterContract v1`)

```mermaid
flowchart LR
    RAW["Raw Protocol Payload (OpenAI / Anthropic / MCP / LangChain / HTTP)"] --> PARSE["1. Protocol Parser (Strict Type Check)"]
    PARSE --> SCHEMA["2. JSON Schema Validator"]
    SCHEMA --> MAP["3. Tool / Verb / Resource Mapper + Conflict Check"]
    MAP --> ID["4. Identity & Provenance Binder"]
    ID --> REQ["AdapterRequest v1 (Canonical)"]
    REQ --> CORE["actentra_core: build_envelope() -> PolicyEngine"]
```

### 2.1 `AdapterRequest v1` Canonical Schema

Every adapter must produce a deterministic structure containing:

| Field | Type | Requirement | Notes |
|---|---|---|---|
| `contract_version` | `"1"` | **Required** | Reject unknown versions fail-closed. |
| `adapter_id` | `str` | **Required** | e.g., `first_party:openai_fn`, `first_party:mcp_stdio`, `custom:my_fw`. |
| `adapter_trust` | `"first_party_verified" \| "integrator_supplied" \| "untrusted_external"` | **Required** | Determined by Gateway/SDK registration, never self-asserted over untrusted wire. |
| `call_id` | `str` | **Required** | Protocol correlation ID (e.g., OpenAI `tool_calls[].id`, Anthropic `tool_use.id`, MCP `id`). |
| `session_id` | `str` | **Required** | Bound to authenticated session in Mode B. |
| `caller_context` | `CallerContext \| AuthToken` | **Required in strict/Mode B** | Optional only in `LOCAL_DEV` Mode A. |
| `tool` | `str` | **Required** | Normalized canonical tool name (lowercase, NFC). |
| `verb` | `read\|write\|delete\|exec\|network\|admin\|other` | **Required** | Must be in `_VALID_VERBS` (`envelope.py#L19`). |
| `resource` | `str` | **Required** | Canonical resource (`path:...`, `sqlite:///...`, `https://...`, `mcp:...`). |
| `params` | `dict[str, Any]` | **Required** | Must be a JSON object (`dict`); non-dict/falsy non-object values are rejected. |
| `schema_digest` | `str \| None` | Optional | SHA-256 of the tool's pinned JSON Schema (mandatory for MCP). |
| `provenance` | `tuple[ProvenanceItem, ...]` | **Required** | Adapter-tagged origin; Gateway overrides `trust="trusted"` from untrusted adapters. |
| `idempotency_key` | `str \| None` | Optional | Extracted from protocol metadata (`_meta.idempotency_key` or header). |

### 2.2 Mandatory Contract Requirements

1. **Strict Protocol Parsing:**
   - String-encoded JSON arguments (e.g., OpenAI `function.arguments`) must decode to a JSON `object` (`dict`). Empty string `""` may map to `{}` only if the tool's schema allows zero required properties; `null`, `[]`, `123`, `false` **must be rejected** with `malformed_input`.
2. **Schema Validation:**
   - When a tool has an advertised JSON Schema (MCP `inputSchema`, OpenAI `parameters`, Anthropic `input_schema`), the adapter must validate `params` against it *before* envelope construction.
3. **Identity Propagation:**
   - Mode A: Propagates `CallerContext` explicitly passed to the adapter or bound at construction; in `CONTROLLED_PILOT`+ raises `IdentitySecurityError` if missing.
   - Mode B: Identity is **never** taken from payload fields alone; it is derived from the transport credential (`resolve_http_caller_context()` or IPC peer credential) and bound to the `AdapterRequest`.
4. **Resource Mapping & Conflict Rejection:**
   - Sensitive tools (`fs.*`, `sql.*`, `http.*`, `shell.*`) must use `resolve_tool_resource()` (`function_calling.py#L315`) or equivalent conflict-detecting mappers. Conflicting candidate targets (e.g., `path` vs. `file_path` differing) must reject fail-closed.
5. **Error Semantics:**
   - Adapters must distinguish and preserve five canonical error classes:
     - `malformed_input` (invalid JSON, schema violation, wrong argument type, resource conflict)
     - `unauthorized_identity` (missing/invalid `CallerContext`, scope failure)
     - `blocked_policy` (`Verdict.DENY` or `Verdict.HOLD` or `Verdict.ASK` unapproved)
     - `execution_failed` (verified pre-execution or clean local executor failure)
     - `outcome_unknown` (postcondition unverifiable, network timeout, worker crash)

---

## 3. Evaluation of Integration Targets

| Integration Target | Current Status (`0.1.0a1`) | Target `AdapterContract v1` Design | Specific Gaps to Close |
|---|---|---|---|
| **OpenAI-Compatible Tool Calls** | `FunctionCallAdapter` (`function_calling.py#L439`) supports `{id, type:"function", function:{name, arguments}}` and `{name, arguments}`. | `OpenAIToolAdapter` implementing `AdapterContract v1`; supports `tools` JSON Schema validation + `tool_calls` array batching. | Reject non-str/non-dict `arguments` (`function_calling.py#L524`) instead of coercing to `{}`. |
| **Anthropic-Native Integrations** | **Not implemented** (docs mention "OpenAI/Anthropic-style", but no `tool_use` / `tool_result` parser exists). | `AnthropicToolAdapter` parsing `content[]` blocks of `type: "tool_use"` (`id`, `name`, `input` dict) and emitting `type: "tool_result"` (`tool_use_id`, `content`, `is_error`). | Build native `tool_use` / `tool_result` adapter; enforce `input` is strictly `dict`. |
| **LangChain** | `LangChainToolWrapper` (`langchain.py#L20`) wraps `invoke`/`run`/callable; exposes `.underlying`. | `LangChainAdapter` with `AdapterContract v1`; deprecate public `.underlying` access in strict mode; support `StructuredTool.args_schema` validation. | Prevent accidental bypass via `.underlying` in strict profiles; validate `args_schema`. |
| **MCP (stdio)** | `MCPStdioProxy` (`mcp_proxy.py#L89`) pins `tools/list` digests, intercepts `tools/call`, spawns `Popen` unsandboxed. | `MCPAdapter (stdio)` with full `inputSchema` validation, strict `arguments` dict check, method allowlist/policy for non-`tools/call` (`sampling/*`, `roots/*`), and Zone 2 worker execution. | Fix falsy `arguments` coercion (`mcp_proxy.py#L176`); validate `inputSchema`; gate non-`tools/call`; sandbox downstream process. |
| **MCP (HTTP / SSE)** | **Not implemented** (explicitly excluded in `docs/guides/mcp-integration.md`). | `MCPHTTPAdapter` mediating Streamable HTTP / SSE JSON-RPC frames over Mode B Gateway with the exact same pinning, schema validation, and Zone 2 isolation. | Implement HTTP/SSE transport framing + session/auth binding. |
| **Local LLMs** | Demo-only `OpenAICompatibleModelClient` + `parse_tool_calls_from_text()` (`examples/real_agent_demo/model_client.py`). | Keep text-to-tool-call extraction strictly in client-side `actentra.clients` / demo layer; feed extracted structured calls into `OpenAIToolAdapter` (`AdapterContract v1`). | Document clearly that text extraction is untrusted pre-adapter normalization, never part of `actentra_core`. |
| **Python Agents** | Native `Boundary` + `FunctionCallAdapter` + `Scoped*Tools`. | Mode A (`Boundary`) or Mode B (`ActentraGatewayClient` Python SDK) using identical `AdapterRequest v1` semantics. | Provide unified `ActentraClient` interface supporting both local `Boundary` and remote Gateway. |
| **JavaScript / TypeScript Agents** | **Not implemented.** | Thin `@actentra/sdk` TS/JS client targeting Mode B Gateway REST/IPC API, emitting `AdapterRequest v1` / OpenAI / Anthropic / MCP payloads with bearer/mTLS auth. | Build lightweight TS client package; no duplicate policy engine in JS. |
| **Custom Agent Frameworks** | Manual `Boundary.execute()` / HTTP `/v1/crossings`. | Implement `AdapterContract v1` Python protocol or POST `AdapterRequest v1` JSON to Mode B `/v1/crossings`. | Publish formal JSON Schema for `AdapterRequest v1` and `CrossingResponse v1`. |
| **Unknown & Future Protocols** | MCP maps unknown tools to `mcp.<name>`; unsupported MCP methods forward unmediated. | **Fail closed:** Unknown protocol versions or unmapped/unregistered tools without explicit policy allow are rejected at adapter boundary; unknown RPC methods denied by default. | Remove silent forwarding of unrecognized MCP methods; require explicit method policy. |

---

## 4. Adapter Trust & Fail-Closed Compliance Checklist

- **Untrusted Adapter Rule:** In Mode B, if an adapter runs inside the untrusted agent process (Zone 0), the Gateway treats the adapter's `tool`/`verb`/`resource`/`provenance` claims as **advisory** for known-sensitive tools and re-derives or cross-checks `resource` and `provenance` server-side before `PolicyEngine.evaluate()`.
- **Fail-Closed Checklist (Required for Every `AdapterContract v1` Implementation):**
  - [ ] Rejects unknown `contract_version`.
  - [ ] Rejects non-dict `params` / `arguments` (no silent `{}` coercion).
  - [ ] Rejects `NaN`, `Infinity`, NUL bytes, and control characters (delegated to `canonicalize_json` / `canonicalize_unicode`).
  - [ ] Validates `params` against tool JSON Schema when present.
  - [ ] Fails closed on resource-target conflict or missing target for sensitive verbs.
  - [ ] Never returns `is_error=False` on `ActionBlockedError`, `PostconditionFailedError`, or `outcome_unknown`.
