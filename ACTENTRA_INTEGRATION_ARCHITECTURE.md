# Actentra — Unified Integration Architecture

**Status:** Phase 2 Implemented Specification  
**Baseline Package:** `actentra==0.1.0a1`  
**Contract Version:** `AdapterContract v1` / `GatewayProtocol v1`

---

## 1. Architectural Overview

Actentra's integration architecture enforces one invariant: **adapters translate; the deterministic core authorizes; trusted executors perform the operation.**

```mermaid
flowchart TB
    subgraph Sources["Integration Sources"]
        S1["OpenAI-Compatible Tool Calls"]
        S2["Anthropic tool_use Blocks"]
        S3["LangChain Tools"]
        S4["MCP stdio Clients"]
        S5["Remote / JS / TS / Custom HTTP Clients"]
    end

    subgraph Adapters["Adapter Layer (sdk/python/actentra/adapters & gateway)"]
        A1["FunctionCallAdapter"]
        A2["AnthropicToolAdapter"]
        A3["LangChainToolWrapper"]
        A4["MCPStdioProxy"]
        A5["GatewayProtocol v1 (/v1/protocol/execute)"]
    end

    subgraph Contract["Versioned Contract & Validation (actentra_core)"]
        V1["validate_json_schema() (Bounded Depth & Size)"]
        C1["AdapterRequest v1 -> normalize_adapter_request()"]
        E1["ActionEnvelope v1 + compute_approval_context_hash()"]
    end

    subgraph Core["Deterministic Security Core"]
        P1["PolicyEngine + CallerContext + ExecutionClaims + ReceiptStore"]
    end

    S1 --> A1
    S2 --> A2
    S3 --> A3
    S4 --> A4
    S5 --> A5

    A1 & A2 & A3 & A4 & A5 --> V1 --> C1 --> E1 --> P1
```

---

## 2. Responsibilities & Boundaries

### 2.1 Adapter Responsibilities
1. Parse **only** the explicitly supported external format (`openai_function_calling`, `anthropic_tool_use`, `langchain`, `mcp_stdio`, `gateway_protocol_v1`).
2. Reject malformed, null, wrong-type, duplicate-key, or oversized inputs before policy evaluation.
3. Map tool names, verbs, and resources deterministically (rejecting ambiguous/conflicting targets).
4. Emit a versioned `AdapterRequest` (`contract_version="1"`) with explicit `adapter_id`, `adapter_version`, `adapter_trust`, `call_id`, `session_id`, `agent_id`, and `provenance`.
5. Route execution exclusively through `Boundary.execute_request()` or `AppServices.submit_crossing()`.
6. Map `AdapterResponse` / `ActionBlockedError` / `PostconditionFailedError` / `IndeterminateOutcomeError` back into protocol-appropriate responses without masking failures or converting `unknown` outcomes to `success`.

### 2.2 Core Responsibilities (`actentra_core`)
- `validate_schema_definition()` & `validate_json_schema()` (`core/actentra_core/schema.py`): Bounded-depth (`16`), bounded-size (`2 MiB`) deterministic JSON Schema subset validation.
- `normalize_adapter_request()` (`core/actentra_core/adapters.py`): Validates `AdapterRequest v1`, enforces provenance trust ceilings, and calls `build_envelope()`.
- `PolicyEngine`, `ReceiptStore`, `ExecutionClaim`, `PendingApprovalRecord`, `compute_approval_context_hash()`: Sole authorization, approval, claim, and audit authority.

---

## 3. Canonical Action Lifecycle & Versioning Strategy

1. **Contract Versioning:** `ADAPTER_CONTRACT_VERSION = "1"` (`core/actentra_core/adapters.py`) and `GATEWAY_PROTOCOL_VERSION = "1"` (`gateway/actentra_gateway/protocol.py`). Unknown versions fail closed with `unsupported_version` / `unsupported_protocol_version`.
2. **Adapter Implementation Versioning:** Each adapter carries its own `adapter_version` (e.g., `"1.0.0"`), independent of the contract version.
3. **Canonical Hash Compatibility:** `normalize_adapter_request()` produces standard `ActionEnvelope` (`envelope_version="1"`), preserving full compatibility with Phase 1 `canonical_hash` and `compute_approval_context_hash()`.

---

## 4. Error Model

`AdapterValidationError` (`core/actentra_core/adapters.py`) and `GatewayProtocolError` (`gateway/actentra_gateway/protocol.py`) emit structured error codes:
- `malformed_input` / `malformed_protocol_request`
- `schema_validation_failed` / `unknown_field` / `schema_too_deep` / `oversized_request`
- `unsupported_version` / `unsupported_protocol_version`
- `unsupported_operation`
- `unauthorized_identity`
- `resource_conflict`
- `blocked_policy`
- `execution_failed`
- `outcome_unknown`

---

## 5. Identity, Provenance & Adapter Trust Model

- **Adapter Trust Levels (`AdapterTrustLevel`):**
  - `first_party_verified`: First-party Actentra adapters (`FunctionCallAdapter`, `AnthropicToolAdapter`, `LangChainToolWrapper`, pinned `MCPStdioProxy`).
  - `integrator_supplied`: Custom Python adapters registered by the embedding application.
  - `untrusted_external`: Unpinned MCP tools and remote `GatewayProtocol v1` clients (unless operator-authenticated).
- **Provenance Trust Ceiling:** `normalize_adapter_request()` downgrades any `trust="trusted"` provenance item asserted by an `untrusted_external` adapter to `trust="unknown"`.
- **Identity:** Remote `GatewayProtocol v1` requests (`POST /v1/protocol/execute`) derive `CallerContext` strictly from transport authentication (`_get_caller_context()`), never from client payload fields.

---

## 6. Language-Independent Gateway Communication Contract (`GatewayProtocol v1`)

- **Endpoint:** `POST /v1/protocol/execute` (`gateway/actentra_gateway/http_service.py`)
- **Required Scopes:** `("crossings:propose", "crossings:execute")` (plus `crossings:execute` check when `execute: true`)
- **Max Message Size:** `2 MiB` (`MAX_PROTOCOL_MESSAGE_BYTES`)
- **Request Fields:** `protocol_version ("1")`, `request_id`, `adapter {id, version, source_protocol}`, `action {tool, verb, resource, params, idempotency_key?}`, optional `agent`, `session_id`, `intent`, `provenance`, `execute (bool)`.
- **Response Fields:** `protocol_version ("1")`, `request_id`, `crossing_id`, `correlation_id`, `status ("success" | "failure" | "unknown" | "blocked" | "approval_required" | "authorized")`, `verdict`, `rule_id`, `executed`, `outcome`, `receipt_ref`, `error`.
- **Trust Boundary Note:** HTTP transport provides authenticated remote mediation, **not** OS-level process/container isolation (which belongs to Phase 3).

---

## 7. Security Invariants Preserved

All 15 Phase 2 invariants are enforced: single deterministic core, canonical normalization across adapters, fail-closed validation, no `{}` coercion, no provenance/identity elevation, Phase 1 approval-context binding, fail-closed execution claims, and truthful `success`/`failure`/`unknown`/`blocked` outcomes.
