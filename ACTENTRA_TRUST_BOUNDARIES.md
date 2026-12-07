# Actentra Phase 0 — Trust Boundaries & Threat Model

**Status:** Phase 0 Architecture Specification (Design Only — No Source Modifications)  
**Scope:** Threat analysis across Mode A (Embedded SDK) and Mode B (Isolated Gateway), grounded in verified source behavior.

---

## 1. Trust Boundary Architecture

### 1.1 Mode A (Embedded SDK) Trust Boundaries

In Mode A, the agent, adapter, `Boundary`, policy engine, `SecretsBroker`, and executors share **one OS process and memory space**.

```mermaid
flowchart LR
    subgraph Untrusted["Untrusted Inputs"]
        U1["LLM Output / Prompt Content"]
        U2["External Data / Tool Results"]
    end

    subgraph Process["Single Python Process (Shared OS Identity & Memory)"]
        AD["Adapter (FunctionCallAdapter / LangChainToolWrapper)"]
        SDK["Boundary + PolicyEngine + ReceiptStore + SecretsBroker"]
        EX["Executors (First-Party or Custom fn)"]
        RAW["Raw Python / OS / Network APIs"]
    end

    U1 & U2 -->|"Boundary 1: Schema & Canonicalization"| AD
    AD -->|"Cooperative Call (Bypassable in-process)"| SDK
    SDK -->|"Boundary 2: Policy & Approval Gate"| EX
    AD -.->|"Bypass Risk: Direct OS/Socket/underlying"| RAW
```

**Mode A Trust Boundary Reality:** Boundary 1 and Boundary 2 are **library-level deterministic gates**. They protect against *accidental* or *model-proposed* unsafe tool calls when the integrating Python code routes calls through `Boundary`. They do **not** contain a compromised Python dependency or malicious same-process code.

### 1.2 Mode B (Isolated Gateway) Trust Boundaries

In Mode B, trust boundaries are **enforced by OS process, identity, network, and filesystem isolation**.

```mermaid
flowchart TB
    subgraph Zone0["Zone 0: Untrusted External / Agent"]
        AG["Agent / LLM Runtime / MCP Client"]
        AD["Protocol Adapter"]
    end

    subgraph Zone1["Zone 1: Gateway Control Plane (Privileged Broker)"]
        ING["AuthN/AuthZ Ingress (mTLS / OIDC / IPC Peer Creds)"]
        CORE["Shared Security Core (Envelope, Policy, Lifecycle, Receipts)"]
        VAULT["SecretsBroker Vault"]
        BRK["Execution Broker"]
        VER["Independent Verifier"]
    end

    subgraph Zone2["Zone 2: Isolated Worker (Low-Privilege OS Sandbox)"]
        WRK["Worker Process / Container / MicroVM"]
        MCP["Downstream MCP Server / Tool"]
    end

    subgraph Zone3["Zone 3: Independent Audit & External Targets"]
        ANC["Off-Host Checkpoint Anchor"]
        EXT["Target FS / DB / External HTTP"]
    end

    AG --> AD -->|"TB-1: Network/IPC + AuthN + AdapterContract v1"| ING
    ING --> CORE --> BRK
    BRK <--> VAULT
    BRK -->|"TB-2: Authenticated IPC + Scoped Warrant"| WRK
    WRK --> MCP
    WRK -->|"TB-3: OS-Restricted FS/Net/Proc"| EXT
    VER -->|"TB-4: Independent State Read"| EXT
    CORE -->|"TB-5: Signed Checkpoint"| ANC
```

---

## 2. Mode A vs. Mode B Security Guarantees

| Security Property | Mode A (Embedded SDK) | Mode B (Isolated Gateway) |
|---|---|---|
| **Deterministic Policy Evaluation** | **Guaranteed** (in-process `PolicyEngine`) | **Guaranteed** (isolated Control Plane) |
| **Bypass Resistance (Same-Process Agent)** | **Not Guaranteed** (shared memory/interpreter) | **Guaranteed** (separate OS process/host) |
| **Authenticated Caller Identity** | **Conditional** (`caller_context` optional by default; forgeable in-process) | **Guaranteed** (mTLS / OIDC / OS peer-cred verified at TB-1) |
| **Credential Isolation** | **Partial** (in-process `SecretsBroker` memory readable by Python) | **Strong** (vault in Zone 1; never exposed to Zone 2 worker memory) |
| **Downstream MCP / Plugin Containment** | **Not Guaranteed** (`serve_stdio` spawns unsandboxed `Popen`) | **Guaranteed** (Zone 2 OS sandbox / microVM) |
| **Audit Log Tamper Resistance** | **Local Tamper-Evidence** (SQLite hash chain; vulnerable to local DB writer) | **Strong** (DB isolated in Zone 1 + off-host `CheckpointAnchor` at TB-5) |
| **Outcome Truthfulness** | **Partial** (postcondition verifier when required; no-postcondition = `locally_observed`) | **Strong** (Broker enforces fail-closed claims, independent verifiers, `unknown_indeterminate` on timeout) |

---

## 3. Comprehensive Threat Model (9 Attacker Profiles)

### 3.1 Malicious Prompt Injection
- **Assets at Risk:** Workspace files, databases, external APIs, secrets, integrity of downstream systems.
- **Attack Surface:** Untrusted text in user prompts, retrieved documents, web pages, emails, or tool outputs (including MCP `tools/call` responses) that steers the LLM into proposing malicious tool calls.
- **Trust Boundary:** TB-1 (Adapter -> Core) and Policy Gate.
- **Existing Protection:** `ProvenanceItem` and `ActionEnvelope.max_taint` (`core/actentra_core/envelope.py#L118`), sticky session/principal taint in `Boundary._execute_internal()` (`sdk/python/actentra/boundary.py#L941-L944`), `PolicyEngine` rules matching `taint` and `risk_tags` (`core/actentra_core/policy.py`), and MCP `tools/list` digest pinning (`gateway/actentra_gateway/mcp_proxy.py#L121`).
- **Proposed Protection:**
  - Mandatory taint propagation from **tool outputs** (not just unpinned tool names) back into the session's `ProvenanceItem` chain.
  - Include `provenance` and `max_taint` in `action_hash_v2` so approvals cannot be replayed across taint-level changes.
  - Strict least-privilege policy templates blocking tainted `write`/`delete`/`network`/`exec` without explicit human approval.
- **Residual Risk:** Actentra **cannot detect** semantic prompt injection inside natural language; if an integrator fails to label untrusted input or configures an overly permissive policy, an injected call within allowed scopes will execute.

### 3.2 Compromised Agent
- **Assets at Risk:** All host resources, credentials, audit log, other tenants/sessions.
- **Attack Surface:** Agent runtime code, Python dependencies, LLM framework callbacks, direct OS/network syscalls, forged `CallerContext`, unwrapped tool references (`LangChainToolWrapper.underlying`).
- **Trust Boundary:** TB-1 (Agent Process -> Gateway Control Plane).
- **Existing Protection:** In Mode A: none against deliberate bypass (`ACTENTRA_VISION_IMPLEMENTATION_AUDIT.md` Section 7.1). In Mode B: `ActentraHTTPHandler._authorize_route()` (`gateway/actentra_gateway/http_service.py#L285`), TLS/mTLS (`MTLSPrincipalRegistry`), and `AppServices._validate_caller_context()` (`gateway/actentra_gateway/services.py#L185`).
- **Proposed Protection:**
  - In Mode B, run the agent in an unprivileged environment with **no direct network/FS/DB access** except the authenticated channel to the Gateway.
  - Remove `caller_context=None` permissive fallback in `AppServices` for Mode B.
  - In Mode A, document explicitly that Mode A assumes a non-malicious host Python process.
- **Residual Risk:** In Mode A, a compromised agent has full process authority and can bypass Actentra entirely. In Mode B, a compromised agent can still abuse any tool/resource that policy explicitly allows for its principal.

### 3.3 Unauthorized User
- **Assets at Risk:** Protected endpoints (`/v1/crossings`, `/v1/approvals/*/approve`, `/v1/freeze`, `/v1/policies`), delegated agent identities, audit logs.
- **Attack Surface:** HTTP API routes, approval endpoints, delegation headers, local CLI/SDK entry points.
- **Trust Boundary:** TB-1 (Client -> Gateway Ingress).
- **Existing Protection:** `ROUTE_SCOPE_MATRIX` and `match_route_scopes()` (`gateway/actentra_gateway/http_service.py#L235`), `resolve_http_caller_context()` (`core/actentra_core/identity.py#L1430`), `CallerContext.is_approver` / `is_trusted_operator` (`core/actentra_core/identity.py#L891-L911`), nonce/timestamp validation (`_validate_nonce_and_timestamp()`).
- **Proposed Protection:**
  - Support OIDC/JWT token validation with audience/issuer/expiry checks in Mode B.
  - Enforce mandatory authentication in `Boundary` when `SecurityProfile` is `CONTROLLED_PILOT` or `EXTERNAL_PRODUCTION`.
- **Residual Risk:** Stolen user credentials (bearer token or client private key) allow the attacker to act as that user within their assigned scopes.

### 3.4 Malicious or Compromised Plugin (e.g., MCP Server / Third-Party Tool)
- **Assets at Risk:** Host filesystem, local network, environment secrets, client LLM context (via rug-pull descriptions or poisoned outputs).
- **Attack Surface:** `MCPStdioProxy` (`serve_stdio`), `tools/list` schema mutations, non-`tools/call` JSON-RPC methods, subprocess execution.
- **Trust Boundary:** TB-2 (Broker -> Worker / Plugin Sandbox).
- **Existing Protection:** `MCPStdioProxy._inspect_tools_list()` pins tool name/description/schema SHA-256 digests and poisons changed tools (`gateway/actentra_gateway/mcp_proxy.py#L121-L150`). `serve_stdio()` avoids `shell=True` (`mcp_proxy.py#L341`).
- **Proposed Protection:**
  - Execute every third-party MCP server inside a **Zone 2 Isolated Worker** (Tier 2 sandbox: no host FS, no unbrokered network, no access to Gateway secrets).
  - Enforce full JSON Schema validation on `tools/call` arguments and reject/gate non-`tools/call` methods (e.g., `sampling/createMessage`, `roots/list`).
  - Mark all plugin responses as `trust="untrusted"` unless explicitly verified.
- **Residual Risk:** A compromised plugin can return misleading data or prompt-injection payloads within its returned text (mitigated only if downstream policies treat plugin outputs as tainted).

### 3.5 Malicious Adapter
- **Assets at Risk:** Resource mapping integrity, provenance accuracy, argument validation, policy bypass via misclassification.
- **Attack Surface:** Custom `resource_fn`, custom `tool_mapper`, malformed `AdapterContract` translations, stripping `ProvenanceItem`s or forging `declared_by="human"`.
- **Trust Boundary:** TB-1 (Adapter -> Security Core).
- **Existing Protection:** `resolve_tool_resource()` rejects conflicting resource candidates (`sdk/python/actentra/adapters/function_calling.py#L315`); `build_envelope()` rejects invalid verbs/empty resources (`core/actentra_core/envelope.py#L172`).
- **Proposed Protection:**
  - Formalize `AdapterContract v1` with strict schema validation and adapter trust tiers (`first_party_verified` vs. `integrator_supplied`).
  - In Mode B, Gateway ingress **re-validates** resource mapping for known-sensitive tools and **strips/overrides** untrusted adapter `trusted` provenance claims unless the adapter holds a signed `TRUSTED_PROVENANCE` scope.
- **Residual Risk:** If a custom integrator-written adapter is explicitly trusted by the operator and mis-maps a custom tool's resource, the core cannot independently infer the true semantics of an opaque custom tool.

### 3.6 Malicious Executor
- **Assets at Risk:** Target resources, outcome integrity (lying about success/failure), secret exfiltration, host integrity.
- **Attack Surface:** `ExecutorRegistry.register()` (`gateway/actentra_gateway/services.py#L115`), `Boundary.execute(fn=...)` (`sdk/python/actentra/boundary.py#L809`), custom Python executors.
- **Trust Boundary:** TB-2 (Broker -> Worker) and TB-4 (Verifier -> Target State).
- **Existing Protection:** First-party executors (`LocalFSExecutor`, `ScopedSQLiteExecutor`, `ScopedHTTPExecutor`) enforce path/SQL/SSRF constraints. `WorkspaceFileVerifier` independently checks file state when policy requires postconditions (`executors/actentra_executors/verifiers.py`).
- **Proposed Protection:**
  - In Mode B, disallow arbitrary untrusted Python `fn` registration in `ExecutorRegistry`; run non-first-party executors in Zone 2 Workers.
  - Fix `AppServices._dispatch_and_record()` so claim-issuance failure (`services.py#L844-L847`) **aborts dispatch fail-closed**.
  - Require independent verifiers for high-risk mutations; never promote unverified returns to `verified_success`.
- **Residual Risk:** For external SaaS APIs without an independent read-back verifier, Actentra cannot prove that an external system's state matches the executor's report.

### 3.7 Compromised Worker
- **Assets at Risk:** Other workers/tenants, Gateway Control Plane, `SecretsBroker` vault, `ReceiptStore` SQLite DB, host OS.
- **Attack Surface:** Worker IPC channel, shared filesystem/mounts, outbound network sockets, kernel syscalls.
- **Trust Boundary:** TB-2 (Worker <-> Broker IPC) and Zone 2 OS Sandbox.
- **Existing Protection:** None in `0.1.0a1` (no worker process separation exists yet).
- **Proposed Protection:**
  - OS-enforced sandbox per worker (see [ACTENTRA_ISOLATION_DESIGN.md](file:///d:/Actentra/ACTENTRA_ISOLATION_DESIGN.md)): restricted OS identity, read-only rootfs, scoped workspace mount, no network (or egress proxy only), Job Object / `cgroups v2` limits.
  - Strict IPC schema validation and size bounds in Broker; worker holds only a single-use `Warrant` and never sees raw `SecretsBroker` store or `ReceiptStore`.
- **Residual Risk:** Kernel zero-day exploits (in shared-kernel sandboxes/containers) or allowed-target abuse within the worker's single leased capability.

### 3.8 Host Administrator
- **Assets at Risk:** All local processes, memory, `SecretsBroker` DPAPI/key material, local SQLite `ReceiptStore`, local `FileCheckpointAnchor`.
- **Attack Surface:** Root/Administrator OS privileges, memory inspection, SQLite DB rewrite + hash-chain recomputation, key theft.
- **Trust Boundary:** TB-5 (Host -> Off-Host Anchor / KMS).
- **Existing Protection:** `SignedCheckpoint`, `KeyRing`, `validate_production_trust_configuration()` (`core/actentra_core/checkpoints.py#L1075`), `is_custody_separated()` (`checkpoints.py#L1054`).
- **Proposed Protection:**
  - Enforce true **off-host** `CheckpointAnchor` (append-only remote log / S3 Object Lock / remote WORM service) and HSM/KMS-backed signing keys for `EXTERNAL_PRODUCTION`.
- **Residual Risk:** **Actentra cannot prevent a malicious host administrator from stopping the gateway, forging in-flight executions, or reading process memory on the host it controls.** Off-host checkpoints only provide *tamper detection* for already-anchored history.

### 3.9 Network Attacker
- **Assets at Risk:** In-transit credentials, `ActionEnvelope` payloads, approvals, internal metadata/SSRF targets (`169.254.169.254`, RFC1918).
- **Attack Surface:** Gateway HTTP listener, outbound HTTP requests (`ScopedHTTPExecutor`), DNS rebinding, HTTP request smuggling, replay attacks.
- **Trust Boundary:** TB-1 (Network Ingress) and TB-3 (Egress).
- **Existing Protection:** Remote bindings require TLS (`ActentraHTTPServer.__init__`, `gateway/actentra_gateway/http_service.py#L2151`); smuggling header checks (`_validate_smuggling_headers`); host header validation (`_validate_host_header`); nonce/timestamp replay protection; `ScopedHTTPExecutor` blocks private/non-global IPs, pins DNS, and revalidates redirects (`executors/actentra_executors/http.py#L425-L555`).
- **Proposed Protection:**
  - Enforce TLS 1.3 minimum and OS-level egress firewall/WFP/netns in Mode B so DNS-rebinding or non-HTTP sockets cannot bypass `ScopedHTTPExecutor`.
  - Distinguish HTTP transport timeouts (`unknown_indeterminate`) from clean pre-send failures (`failed`) to prevent unsafe duplicate retries.
- **Residual Risk:** DDoS/volumetric exhaustion at network edge (must be mitigated by upstream load balancer/WAF); compromise of external DNS/BGP infrastructure.

---

## 4. Explicit Non-Goals (Threats Actentra Cannot Prevent)

1. **Same-Process Bypass in Mode A:** Python code in the same interpreter as `Boundary` can always bypass Actentra.
2. **Compromised Host OS / Kernel / Root Administrator:** No user-space gateway can defeat an attacker with root/SYSTEM privileges on the same machine.
3. **Semantic / Business-Intent Verification:** Deterministic rules cannot prove whether an allowed action (e.g., `fs.write` to an allowed workspace file) reflects legitimate business intent or a clever social-engineering/prompt-injection payload.
4. **General Data Loss Prevention (DLP) / Covert Channels:** If a policy allows `http.post` to a public URL, Actentra's SSRF defense and secret redaction do not prevent an agent from encoding non-secret sensitive text into that POST body.
5. **External Transactionality:** Actentra cannot roll back an external HTTP mutation or third-party API call after a network timeout.
