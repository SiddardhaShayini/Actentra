# Actentra Phase 0 — Target Architecture Specification

**Status:** Phase 0 Architecture Specification (Design Only — No Source Modifications)  
**Baseline Version:** `actentra` `0.1.0a1` (`pyproject.toml`)  
**Target Direction:** Dual-mode execution security infrastructure (Mode A: Embedded Python SDK; Mode B: Isolated Execution Gateway) backed by one shared deterministic security core (`actentra_core`).

---

## 1. Architectural Thesis & Design Principles

Actentra is designed as **deterministic AI execution security infrastructure**—not a prompt filter, not an LLM-based guardrail, and not a wrapper that obscures where trust boundaries actually lie.

The target architecture commits to four foundational principles:

1. **Dual Execution Modes with Explicit Guarantees:**
   - **Mode A (Embedded SDK):** Preserves the lightweight in-process Python integration experience (`Boundary`, `FunctionCallAdapter`, `LangChainToolWrapper`). It provides deterministic policy mediation, canonicalization, approval binding, and tamper-evident local receipts, **without claiming process isolation**.
   - **Mode B (Isolated Gateway):** Establishes an independent execution authority (`Gateway` + `Execution Broker` + `Isolated Workers`) across an OS process/network boundary. It enforces OS-level filesystem, network, process, and credential isolation that a compromised agent cannot bypass.
2. **One Shared Deterministic Security Core (`actentra_core`):**
   - Both modes execute the exact same canonicalization, envelope hashing, policy evaluation, identity/warrant verification, lifecycle state machine, outcome truthfulness, and receipt/checkpoint logic.
3. **Strict Separation of Protocol Parsing from Security Evaluation:**
   - Protocol adapters (OpenAI, Anthropic, LangChain, MCP, local LLM clients, JS/TS clients) normalize external tool calls into a versioned `AdapterContract` outside the core. Arbitrary model text parsing **never** enters `actentra_core`.
4. **Fail-Closed & Outcome Truthfulness:**
   - Missing identity (in enforcing profiles), malformed arguments, claim-issuance failures, unverifiable required postconditions, and ambiguous remote timeouts must fail closed or record `unknown`—never silently downgrade to `success` or unguarded execution.

---

## 2. Current-State Baseline (Verified Repository Inspection)

The current repository (`0.1.0a1`) is structured into five packages (`pyproject.toml`):

| Package | Path | Current Role & Key Symbols | Verified Strengths | Verified Architectural Gaps |
|---|---|---|---|---|
| `actentra_core` | `core/actentra_core/` | `ActionEnvelope`, `build_envelope`, `compute_action_hash` (`envelope.py`); `canonicalize_windows_path`, `canonicalize_resource`, `canonicalize_json` (`canonicalize.py`); `PolicyEngine`, `PolicyStore`, `parse_policy_dict` (`policy.py`); `CallerContext`, `DelegationRegistry`, `resolve_http_caller_context` (`identity.py`); `Warrant`, `WarrantRegistry` (`warrants.py`); `ReceiptStore`, `verify_log` (`receipts.py`); `SignedCheckpoint`, `SecurityProfile`, `validate_production_trust_configuration` (`checkpoints.py`). | Deterministic deny-overrides policy; strict Windows/POSIX path canonicalization; Ed25519 signed checkpoints; SQLite WAL hash-chained receipts; lifecycle & idempotency state machine. | `compute_action_hash()` omits `provenance`, `intent`, `framework`, and `model`; `shadow` mode returns `Verdict.ALLOW` in `PolicyEngine._finalize_decision()`; `CallerContext` is an unauthenticated Python dataclass when constructed in-process. |
| `actentra` (SDK) | `sdk/python/actentra/` | `Boundary` (`boundary.py`); `FunctionCallAdapter` (`adapters/function_calling.py`); `LangChainToolWrapper` (`adapters/langchain.py`); `SecretsBroker`, `dpapi_protect` (`secrets.py`). | `Boundary.execute()` / `Boundary.run()` enforce canonicalization, lease conflicts, single-use session-bound approvals, and `WorkspaceFileVerifier` postconditions for `path:` writes/deletes. | `Boundary.execute(fn=...)` accepts arbitrary in-process callables; `caller_context=None` skips identity checks (`boundary.py#L883`); `FunctionCallAdapter.execute_call()` coerces non-str/non-dict arguments to `{}` (`function_calling.py#L524`); `LangChainToolWrapper.underlying` remains accessible for direct bypass. |
| `actentra_gateway` | `gateway/actentra_gateway/` | `AppServices`, `ExecutorRegistry` (`services.py`); `ActentraHTTPHandler`, `ActentraHTTPServer`, `ROUTE_SCOPE_MATRIX` (`http_service.py`); `MCPStdioProxy`, `serve_stdio` (`mcp_proxy.py`). | Remote HTTP requires TLS + auth + route scopes (`_authorize_route`); mTLS certificate binding (`MTLSPrincipalRegistry`); `MCPStdioProxy` pins `tools/list` digests against rug-pulls. | `AppServices._dispatch_and_record()` swallows *any* exception from `issue_execution_claim()` and dispatches anyway (`services.py#L844-L847`); `ExecutorRegistry.register()` permits arbitrary callables; `MCPStdioProxy` forwards non-`tools/call` methods unmediated, coerces falsy `arguments` to `{}` (`mcp_proxy.py#L176`), does not validate full JSON Schema, and runs downstream servers via `subprocess.Popen` without an OS sandbox (`mcp_proxy.py#L341`). |
| `actentra_executors` | `executors/actentra_executors/` | `LocalFSExecutor` (`fs.py`); `ScopedSQLiteExecutor` (`sqlite.py`); `ScopedHTTPExecutor` (`http.py`); `WorkspaceFileVerifier` (`verifiers.py`). | Win32 handle/reparse-point & POSIX fd-relative FS confinement; SQLite single-statement parameterized authorizer; HTTP DNS pinning, redirect revalidation, private-IP blocking. | `ScopedHTTPExecutor.execute()` returns a normal dict on `HTTPError` (4xx/5xx) (`http.py#L586-L604`), which `Boundary`/`AppServices` record as `success` when no postcondition is required; network timeouts raise `ExecutorError` and record `failure` even if remote state mutated. |
| `actentra_cli` | `cli/actentra_cli/` | Typer CLI (`main.py`). | Operational entry point for policy lint, receipt verify, gateway serve, MCP proxy. | Shares host process authority with downstream tools unless isolated by operator. |

---

## 3. Target System Architecture

```mermaid
flowchart TB
    subgraph Agents["Untrusted / Semi-Trusted Agent Layer"]
        A1["Python Agent (Mode A)"]
        A2["Python / JS / TS / Remote Agent (Mode B)"]
        A3["MCP Client / Claude / Cursor"]
        A4["Local LLM Runtime (via Out-of-Core Adapter)"]
    end

    subgraph Adapters["Versioned Adapter Layer (AdapterContract v1)"]
        AD1["FunctionCallAdapter (OpenAI / Anthropic)"]
        AD2["LangChainToolWrapper"]
        AD3["MCP Proxy (stdio + HTTP/SSE)"]
        AD4["Gateway Client SDK (HTTP/gRPC)"]
    end

    subgraph Core["Shared Deterministic Security Core (actentra_core)"]
        C1["Canonicalizer & ActionEnvelope v2"]
        C2["Identity, Delegation & Warrant Verifier"]
        C3["PolicyEngine & Risk/Taint Evaluator"]
        C4["Lifecycle, Idempotency & Approval Gate"]
        C5["Audit ReceiptStore & Signed Checkpoints"]
    end

    subgraph ModeA["Mode A: Embedded SDK (In-Process)"]
        MA1["Boundary.execute / Boundary.run"]
        MA2["In-Process First-Party / Registered Executors"]
        MA3["Local Verifiers & DPAPI/Env SecretsBroker"]
    end

    subgraph ModeB["Mode B: Isolated Execution Gateway (Out-of-Process)"]
        MB1["Authenticated Ingress (mTLS / OIDC / Bearer)"]
        MB2["AppServices & Execution Broker"]
        MB3["Broker-Held Secrets Vault"]
        MB4["OS-Isolated Worker Pool (Win32 AppContainer/Job | Linux ns/Landlock/seccomp)"]
        MB5["Independent Verifiers & External Checkpoint Anchor"]
    end

    A1 --> AD1 & AD2 --> MA1
    A2 --> AD4 --> MB1
    A3 --> AD3 --> MB1
    A4 --> AD1

    MA1 <--> Core
    MA1 --> MA2 --> MA3

    MB1 --> MB2
    MB2 <--> Core
    MB2 -->|"Authenticated IPC + Capability Token"| MB4
    MB2 <--> MB3
    MB4 --> MB5
```

---

## 4. Mode A: Embedded SDK Specification

Mode A preserves Actentra's zero-daemon developer experience (`pip install actentra`) for single-process Python applications, CI tools, and local development.

### 4.1 Public API & Compatibility
- **Preserved Entry Points:** `Boundary`, `Boundary.from_files()`, `Boundary.from_yaml()`, `Boundary.execute()`, `Boundary.run()`, `Boundary.dry_run()`, `FunctionCallAdapter`, `LangChainToolWrapper`, `wrap_langchain_tool()`, `ScopedFSTools`, `ScopedSQLiteTools`, `ScopedHTTPTools`.
- **Hardening Additions (Backwards-Compatible Opt-In -> Strict Default in `CONTROLLED_PILOT`+):**
  - `strict_identity: bool = False` (default `False` in `LOCAL_DEV`, `True` in `CONTROLLED_PILOT`/`EXTERNAL_PRODUCTION`): requires an explicit `CallerContext` on `Boundary.execute()`/`run()`.
  - `allow_raw_callables: bool = True` in `LOCAL_DEV`, `False` when `Boundary` is configured in `strict` mode (requires registered named executors rather than ad-hoc `fn=` lambdas).
  - `require_schema_validation: bool = True` in adapters.

### 4.2 Internal Security Boundary & Executor Contracts
- **Mediation Flow:** Adapter -> `CallerContext` check -> `Warrant` check -> `build_envelope()` -> Idempotency & Lifecycle (`created`) -> Resource Lease conflict check -> `PolicyEngine.evaluate()` -> `ASK` / `HOLD` / `DENY` gate -> Execution Claim issuance (fail-closed) -> Executor dispatch -> Postcondition verification -> Outcome & Receipt recording.
- **Executor Contract:** Executors in Mode A implement `(ActionEnvelope, Decision) -> ExecutionOutcome | Any`. First-party executors (`LocalFSExecutor`, `ScopedSQLiteExecutor`, `ScopedHTTPExecutor`) re-validate canonicalized resources and policy `constraints` at execution time.

### 4.3 Identity, Policy Enforcement & Explicit Trust Limitations
- **Identity:** `Boundary` accepts `CallerContext`. In-process `CallerContext` is a Python object; Actentra **cannot** cryptographically prevent same-process Python code from constructing a `CallerContext` or mutating private attributes.
- **Explicit Trust Limitations (Must Be Documented in User-Facing Docs):**
  1. **No Process Isolation:** Any Python code sharing the interpreter can call `os.system`, `open()`, `socket`, `ctypes`, or `LangChainToolWrapper.underlying` directly, bypassing `Boundary`.
  2. **No Memory Isolation:** `SecretsBroker` secrets in memory can be read by malicious in-process code.
  3. **No OS-Enforced Containment:** Mode A relies on cooperative mediation and first-party executor self-checks, not kernel-enforced sandboxing.

---

## 5. Mode B: Isolated Execution Gateway Specification

Mode B is the **authoritative security boundary** for untrusted agents, multi-user deployments, third-party MCP servers, and production workloads.

### 5.1 Agent-to-Gateway Authentication
- **Remote Transports:** Mandatory TLS 1.3+ with mTLS client certificates (`MTLSPrincipalRegistry`) or signed bearer/OIDC JWT tokens bound to a `PrincipalType` (`AGENT`, `AUTHENTICATED_OPERATOR`, `HUMAN_APPROVER`, `SERVICE`).
- **Local Transports:** Authenticated local IPC (Unix Domain Socket with `SO_PEERCRED` / Windows Named Pipe with DACL + `GetNamedPipeClientProcessId`) or loopback HTTPS with per-session ephemeral bearer token + nonce/timestamp replay protection.
- **No Unauthenticated Service Bypass:** `AppServices` in Mode B must reject `caller_context=None` on all crossing/approval/admin paths.

### 5.2 Capability-Based Authorization
- Every crossing is authorized by combining:
  1. **Authenticated Principal & Delegation Chain** (`CallerContext` + `DelegationRegistry` verified against signed `DelegationGrant`).
  2. **Policy Verdict** (`PolicyEngine.evaluate()` under `ENFORCING` mode—`shadow` mode is prohibited in `EXTERNAL_PRODUCTION` or must be explicitly flagged as non-enforcing).
  3. **Scoped Capability Warrant (`Warrant`):** Short-lived, Ed25519-signed capability token issued by the Gateway/Broker for a single crossing (`crossing_id`, `canonical_hash`, `tool`, `resource`, `constraints`, `exp`), passed to the Isolated Worker.
  4. **Context-Bound Approval:** When `Verdict.ASK` triggers, the approval binds `action_hash_v2` (including provenance, taint, and policy version—fixing the current `compute_action_hash` omission).

### 5.3 Execution Broker & Isolated Workers
- **Separation of Duties:**
  - **Gateway / Control Plane (`AppServices` + `PolicyStore` + `ReceiptStore` + `SecretsBroker`):** Holds policy, signing keys, receipt DB, and raw secrets. Never executes untrusted tool code or spawns untrusted MCP binaries in its own address space/OS identity.
  - **Execution Broker:** Translates an authorized `ActionEnvelope` + `Warrant` into a worker dispatch request, selects/spawns an isolated worker matching the tool's trust tier, injects only the scoped capability/secret needed for that single call (or proxies outbound HTTP itself), enforces wall-clock/memory/output limits, and collects raw execution evidence.
  - **Isolated Workers:** Ephemeral or pooled OS-restricted processes (or microVMs/Hyper-V containers for untrusted plugins). Workers have **no access** to the receipt SQLite DB, signing keys, policy files, or ungranted secrets.

### 5.4 OS-Enforced Restrictions, IPC, Lifecycle & Audit
- **Filesystem, Network, Process, Resource Limits:** Enforced by the OS kernel (detailed in [ACTENTRA_ISOLATION_DESIGN.md](file:///d:/Actentra/ACTENTRA_ISOLATION_DESIGN.md)).
- **Credential Isolation:** `SecretsBroker` remains in the Gateway/Broker. For `http.*`, the Broker either performs the outbound request on behalf of the worker or injects the resolved header in a dedicated egress proxy so the worker never sees raw credentials.
- **IPC Security:** Length-prefixed, schema-validated JSON/CBOR over OS-authenticated Named Pipes (Windows) or Unix Domain Sockets (Linux) with strict payload size caps (e.g., 2 MiB) and non-executable shared memory.
- **Worker Lifecycle & Recovery:** `idle -> leased -> executing -> terminating -> reaped`. On timeout or crash, the Broker kills the entire Job Object / cgroup, transitions the lifecycle state to `unknown_indeterminate` (for side-effecting calls) or `failed` (if pre-dispatch), and runs startup reconciliation (`recover_system_state()`).
- **Audit & Evidence Collection:** Workers return structured execution observations; **independent verifiers** (e.g., `WorkspaceFileVerifier` running in the Broker/Verifier context, not inside the untrusted worker) produce `ObservationRecord` + `EvidenceRecord` before `ReceiptStore` promotes an action to `succeeded`.

---

## 6. Shared Security Core vs. Mode-Specific Components

| Component | Shared (`actentra_core`) | Mode A Specific (`actentra`) | Mode B Specific (`actentra_gateway` / Broker) |
|---|---|---|---|
| **Action Contract** | `ActionEnvelope` (v1/v2), `ActionSpec`, `AgentInfo`, `IntentInfo`, `ProvenanceItem` | In-process Python builders | Wire deserialization + strict schema validation |
| **Canonicalization** | `canonicalize_unicode`, `canonicalize_windows_path`, `canonicalize_resource`, `canonicalize_json`, `hash_canonical` | Path helpers (`path_resource`) | Wire-level normalization & size bounds |
| **Policy Evaluation** | `PolicyEngine`, `PolicyPack`, `PolicyStore`, `assess_risk`, `SessionBudgetTracker`, `lint_policy` | Local YAML/file loading | Hot-reload admin API + multi-worker policy distribution |
| **Identity & Warrants** | `CallerContext`, `PrincipalType`, `DelegationGrant`, `Warrant`, `verify_warrant` | Optional local `CallerContext` | Transport AuthN (mTLS, OIDC/JWT, IPC peer creds) + mandatory `CallerContext` |
| **Approval & Lifecycle** | `ActionLifecycleState`, `IdempotencyRecord`, `PendingApprovalRecord`, `ExecutionClaim` (fail-closed) | In-memory + SQLite `ApprovalGrant` / `cli_approval_prompt` | REST/UI approval workflow + context-bound `action_hash_v2` |
| **Provenance & Taint** | `ProvenanceItem`, `max_taint`, taint propagation rules | Adapter-supplied provenance | Gateway-enforced provenance tagging per ingress/worker |
| **Outcome Semantics** | Standardized `ExecutionOutcome` (`verified_success`, `unverified_completed`, `failed`, `unknown_indeterminate`, `blocked`) | Direct exception/return mapping | Broker timeout/crash -> `unknown_indeterminate`; HTTP 4xx/5xx classification |
| **Audit & Verification** | `ReceiptStore`, `verify_log`, `SignedCheckpoint`, `KeyRing`, `SecurityProfile` | Local SQLite DB + optional anchor | Mandatory external/off-host `CheckpointAnchor` in `EXTERNAL_PRODUCTION` |
| **Isolation & Secrets** | Interface contracts (`SecretsRedactor` protocol) | In-process `SecretsBroker` (DPAPI/env) | Broker-isolated vault + OS-sandboxed workers + egress proxy |

---

## 7. Unresolved Architectural Decisions

1. **Action Hash v2 Migration (`action_hash_v2`):** Including `provenance` and `intent` in `compute_action_hash()` fixes approval-context substitution but changes hash digests for existing v1 receipts. *Decision needed:* Introduce `envelope_version = "2"` alongside v1 verification compatibility, or add a separate `context_hash` field to `PendingApprovalRecord`?
2. **HTTP 4xx/5xx Outcome Semantics:** `ScopedHTTPExecutor` currently returns a dict with `status_code` for 4xx/5xx (`http.py#L586-L604`). *Decision needed:* Should 4xx/5xx remain `unverified_completed` (HTTP transport succeeded, server returned application status) or map 5xx to `unknown_indeterminate` / `failed` by policy?
3. **Mode B Primary IPC Serialization:** JSON over length-prefixed framing (zero new runtime deps, matches `canonicalize_json`) vs. Protobuf/gRPC (stronger schema evolution, adds binary/runtime dependencies).
4. **Windows Tier-2 Isolation Requirement:** Whether Windows 11 production deployments of untrusted MCP servers will require Hyper-V-isolated containers / WSL2 microVMs as a hard prerequisite, or support AppContainer + Job Objects as a documented degraded tier.
