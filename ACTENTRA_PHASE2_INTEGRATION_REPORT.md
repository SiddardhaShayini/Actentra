# Actentra Phase 2 — Unified Integration Architecture Report

**Branch:** `integration/phase2-unified-adapter-architecture`  
**Base Commit:** `5edea5c` (`Merge pull request #15 from SiddardhaShayini/security/phase1-execution-truth-hardening`)  
**Package Version:** `actentra==0.1.0a1`  
**Date:** 2026-12-07

---

## 1. Initial Repository State & 2. Branch / Base Commit

- Local `main` was fast-forwarded to `origin/main` at `5edea5c` (containing Phase 1 commit `7b8667a` and Phase 0 architecture specs).
- Created dedicated branch `integration/phase2-unified-adapter-architecture` from `main` (`5edea5c`); `main` remains untouched.
- Pre-existing modification `examples/real_agent_demo/actentra_real_agent_demo.ipynb` was preserved untouched.

---

## 3. Phase 0 Specification Compliance & 4. Phase 1 Baseline Preservation

- Implemented `AdapterContract v1` (`core/actentra_core/adapters.py`) and `GatewayProtocol v1` (`gateway/actentra_gateway/protocol.py`) per `ACTENTRA_ADAPTER_CONTRACT.md` and `ACTENTRA_PHASE_ROADMAP.md`.
- No conflicts with Phase 1 execution-truth hardening were introduced; all 11 Phase 1 regression tests in `tests/unit/test_phase1_security_hardening.py` continue to pass unchanged.

---

## 5. Files Inspected

- `core/actentra_core/envelope.py`, `core/actentra_core/canonicalize.py`, `core/actentra_core/identity.py`, `core/actentra_core/receipts.py`, `core/actentra_core/__init__.py`
- `sdk/python/actentra/boundary.py`, `sdk/python/actentra/adapters/function_calling.py`, `sdk/python/actentra/adapters/langchain.py`, `sdk/python/actentra/adapters/__init__.py`, `sdk/python/actentra/__init__.py`
- `gateway/actentra_gateway/http_service.py`, `gateway/actentra_gateway/mcp_proxy.py`, `gateway/actentra_gateway/services.py`, `gateway/actentra_gateway/__init__.py`

---

## 6. Implemented Architecture

1. **Shared Strict Schema Validator (`core/actentra_core/schema.py`):** Zero-dependency `validate_schema_definition()` and `validate_json_schema()` enforcing types (`bool` distinct from `int`/`number`), `required`, `properties`, `additionalProperties`, `items`, `enum`, `minLength`/`maxLength`, `minimum`/`maximum`, `minItems`/`maxItems`, explicit `null`, bounded depth (`16`), and bounded payload size (`2 MiB`).
2. **Versioned Adapter Contract (`core/actentra_core/adapters.py`):** `AdapterRequest` (`contract_version="1"`), `AdapterResponse`, `AdapterValidationError`, and `normalize_adapter_request()` producing canonical `ActionEnvelope`s via `build_envelope()` while enforcing a provenance trust ceiling (`untrusted_external` cannot assert `trust="trusted"`).
3. **Unified Boundary Dispatch (`sdk/python/actentra/boundary.py`):** Added `Boundary.execute_request()` as the single normalized entry point for adapters.
4. **Language-Independent Gateway Contract (`gateway/actentra_gateway/protocol.py`, `http_service.py`):** Added `GatewayProtocol v1` (`parse_gateway_request()`, `build_gateway_response()`) and `POST /v1/protocol/execute` in `ActentraHTTPHandler` and `ROUTE_SCOPE_MATRIX`.

---

## 7. Implemented Adapters & Actual Support Levels

| Integration Target | Entry Point | Actual Support Level |
|---|---|---|
| **OpenAI-compatible tool calls** | `FunctionCallAdapter` (`sdk/python/actentra/adapters/function_calling.py`) | **Format-compatible & contract-aligned** (dictionary/JSON call objects; rejects duplicate JSON keys, malformed args, and `input_schema` violations; not an OpenAI HTTP SDK client). |
| **Anthropic `tool_use` / `tool_result`** | `AnthropicToolAdapter` (`sdk/python/actentra/adapters/anthropic.py`) | **Format-compatible & contract-aligned** (parses `tool_use` blocks, emits `tool_result` blocks, validates `input_schema`; not an Anthropic HTTP SDK client). |
| **LangChain** | `LangChainToolWrapper` (`sdk/python/actentra/adapters/langchain.py`) | **Python wrapper & contract-aligned** (routes `invoke`/`run` through `AdapterRequest` + `Boundary.execute_request()`; `.underlying` bypass limitation in Mode A remains documented). |
| **MCP (stdio)** | `MCPStdioProxy` (`gateway/actentra_gateway/mcp_proxy.py`) | **Stdio JSON-RPC proxy & contract-aligned** (pins `tools/list`, validates `tools/call` against pinned `inputSchema`, supports `allowed_unmediated_methods`, routes through `Boundary.execute_request()`). |
| **MCP (HTTP / SSE)** | — | **Deferred** (not implemented in Phase 2; only stdio MCP is supported). |
| **Local LLMs** | `examples/real_agent_demo/model_client.py` | **Out-of-core demo client** (text-to-tool-call extraction stays outside `actentra_core`). |
| **JavaScript / TypeScript SDK** | — | **Deferred** (server-side `GatewayProtocol v1` `POST /v1/protocol/execute` is implemented; standalone `@actentra/sdk` npm package is deferred). |
| **Custom Python / HTTP Clients** | `Boundary.execute_request()` / `POST /v1/protocol/execute` | **Implemented & contract-aligned**. |

---

## 8. Canonical Normalization & 9. Validation / Error Behavior

- Equivalent calls across `FunctionCallAdapter`, `AnthropicToolAdapter`, `LangChainToolWrapper`, and `MCPStdioProxy` normalize to identical `ActionEnvelope`s and `canonical_hash` digests (verified by `test_cross_adapter_canonical_equivalence`).
- `FunctionCallAdapter` rejects duplicate JSON keys (`{"a": 1, "a": 2}`) via `object_pairs_hook`.
- `AdapterValidationError` and `GatewayProtocolError` preserve structured error codes (`malformed_input`, `schema_validation_failed`, `unsupported_version`, `unknown_field`, `schema_too_deep`, `oversized_request`).

---

## 10. Gateway Communication Contract (`GatewayProtocol v1`)

- `POST /v1/protocol/execute` requires route scopes `("crossings:propose", "crossings:execute")`, validates `GatewayRequest v1` (`2 MiB` cap, `additionalProperties=False`, explicit boolean `execute`), derives identity solely from transport-authenticated `CallerContext`, downgrades client-asserted `trusted` provenance for non-operators, and returns `GatewayResponse v1` preserving `success`, `failure`, `unknown`, `blocked`, and `approval_required` semantics.

---

## 11. Security Tests & 12. Compatibility Results

- Added `tests/unit/test_phase2_adapter_conformance.py` (**7 tests, all passing**):
  1. `test_adapter_contract_v1_validation_and_provenance_ceiling`
  2. `test_strict_schema_validator_edge_cases`
  3. `test_anthropic_tool_adapter_conformance`
  4. `test_function_call_adapter_rejects_duplicate_json_keys`
  5. `test_cross_adapter_canonical_equivalence`
  6. `test_mcp_pinned_input_schema_validation_and_method_policy`
  7. `test_gateway_protocol_v1_contract_and_outcomes`
- All existing adapter, MCP, and Phase 1 security tests pass without weakening assertions.

---

## 13. Full Validation Results

| Check | Command | Result |
|---|---|---|
| **Full `pytest` Suite** | `.\.venv\Scripts\pytest.exe` | **508 passed, 9 skipped** in 81.34s (baseline: 501 passed, 9 skipped; +7 new tests) |
| **Ruff Lint** | `.\.venv\Scripts\ruff.exe check .` | **All checks passed** |
| **Mypy Strict** | `.\.venv\Scripts\mypy.exe` | **0 issues in 48 source files** |
| **Package Build** | `uv build --offline --out-dir dist-phase2` | **Built `.whl` and `.tar.gz`** |
| **Isolated Wheel Import** | `uv run --offline --isolated --no-project --with dist-phase2\actentra-0.1.0a1-py3-none-any.whl python -c "..."` | **`PHASE2_WHEEL_OK 0.1.0a1 True True True`** |

---

## 14. API & Schema Changes

- **Additive Python APIs:** `actentra_core.adapters`, `actentra_core.schema`, `Boundary.execute_request()`, `AnthropicToolAdapter`, `gateway.protocol` (`POST /v1/protocol/execute`), optional `input_schema` parameter on `FunctionCallAdapter.register_tool()`, `AnthropicToolAdapter.register_tool()`, and `LangChainToolWrapper.__init__()`, optional `allowed_unmediated_methods` on `MCPStdioProxy.__init__()`.
- **SQLite Schema:** Unchanged from Phase 1.

---

## 15. Known Limitations & 16. Deferred Work

- **Deferred:** MCP HTTP/SSE transport, standalone `@actentra/sdk` TypeScript/JavaScript package, OS-level process/container/microVM isolation (Phase 3), and OIDC/off-host checkpoint anchoring (Phase 4).
- **Mode A Limitation:** In-process Python callers can still bypass `Boundary` or access `LangChainToolWrapper.underlying`.

---

## 17. Exact Changed Files & Commits

Changed / added files on `integration/phase2-unified-adapter-architecture`:
- `core/actentra_core/schema.py` (new)
- `core/actentra_core/adapters.py` (new)
- `core/actentra_core/__init__.py`
- `sdk/python/actentra/boundary.py`
- `sdk/python/actentra/adapters/anthropic.py` (new)
- `sdk/python/actentra/adapters/function_calling.py`
- `sdk/python/actentra/adapters/langchain.py`
- `sdk/python/actentra/adapters/__init__.py`
- `sdk/python/actentra/__init__.py`
- `gateway/actentra_gateway/mcp_proxy.py`
- `gateway/actentra_gateway/protocol.py` (new)
- `gateway/actentra_gateway/http_service.py`
- `gateway/actentra_gateway/__init__.py`
- `tests/unit/test_phase2_adapter_conformance.py` (new)
- `ACTENTRA_INTEGRATION_ARCHITECTURE.md` (new)
- `ACTENTRA_PHASE2_INTEGRATION_REPORT.md` (new)

---

## 18. Phase 2 Acceptance Checklist

- [x] A versioned adapter contract is implemented.
- [x] A canonical action normalization path is implemented.
- [x] Strict shared validation is implemented.
- [x] Existing adapters use the shared contract.
- [x] MCP integration follows the contract without losing existing protections.
- [x] Language-independent gateway communication is specified and implemented (`GatewayProtocol v1`).
- [x] Adapter conformance tests exist.
- [x] Cross-adapter equivalence tests pass.
- [x] No adapter bypasses the deterministic core.
- [x] All Phase 1 regression tests pass.
- [x] Full validation results are documented.
- [x] `ACTENTRA_INTEGRATION_ARCHITECTURE.md` is complete.
- [x] `ACTENTRA_PHASE2_INTEGRATION_REPORT.md` is complete.
- [x] `main` remains untouched and unmerged.

---

## 19. Recommended Phase 3 Starting Point

Proceed to **Phase 3 (Broker-Worker Split & Native OS Isolation)** per `ACTENTRA_ISOLATION_DESIGN.md` and `ACTENTRA_PHASE_ROADMAP.md`: separate `ExecutionBroker` from `IsolatedWorker`, implement authenticated local IPC (Win32 Named Pipes + Linux UDS), and enforce Tier-1 OS sandboxing (Windows AppContainer/Restricted Token + Job Objects; Linux namespaces + Landlock + seccomp + cgroups v2).
