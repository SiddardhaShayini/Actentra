# Actentra Enterprise Architecture

**Package Version:** `actentra==0.1.0a1` (Phase 6 — Enterprise Architecture, Governance & Operational Readiness)

---

## 1. System Architecture

Actentra preserves a single deterministic security core (`actentra_core`) shared across both **Mode A** (in-process Python SDK `Boundary`) and **Mode B** (out-of-process `ActentraHTTPServer` + `AppServices` + `ExecutionBroker` + OS-isolated `WorkerRuntime`).

```mermaid
flowchart TB
    subgraph Ingress["Authenticated Ingress & Adapters"]
        HTTP["ActentraHTTPServer (/v1/protocol/execute, /v1/admin/*, /v1/mcp)"]
        SDK["Mode A Boundary & Framework Adapters"]
    end

    subgraph ControlPlane["Control Plane (AppServices + actentra_core)"]
        ID["Identity, Tenant Binding, RBAC & Delegation"]
        POL["PolicyEngine, Scoped Evaluator & Policy Lifecycle"]
        APP["Approval Governance (Context Hash, SoD, Quorum, Revocation)"]
        SEC["SecretsBroker & KeyRing"]
        AUD["ReceiptStore (SQLite WAL Hash Chain + Admin Audit + Retention)"]
        OBS["Bounded OperationalMetrics & Correlation Events"]
    end

    subgraph ExecPlane["Execution Plane (Mode B Isolated)"]
        BRK["ExecutionBroker (Authenticated IPC + Claims)"]
        WRK["WorkerRuntime (Win32 Low-IL/AppContainer | Linux ns/Landlock)"]
    end

    HTTP --> ID --> POL --> APP --> BRK
    SDK --> ID
    BRK -->|"HMAC-SHA256 IPC + Scoped Secrets"| WRK
    BRK --> AUD
    APP --> AUD
    POL --> AUD
    SEC --> BRK
```

---

## 2. Trust Boundaries

1. **Ingress / Transport Boundary:** `resolve_http_caller_context()` binds identity from mTLS certificates, `act1.` Ed25519/HMAC-SHA256 tokens, offline RS256 OIDC JWTs (`verify_oidc_jwt_rs256()`), or configured `token_principals`. `tenant_id` is derived exclusively from authenticated `CallerContext` (`resolve_authenticated_tenant_id()`). Agent-supplied `tenant_id` mismatches fail closed.
2. **Core & Data-Access Boundary:** `ReceiptStore` enforces `tenant_id` filtering on receipts, pending approvals, action lifecycles/transitions, sessions, resource leases, role assignments, policy versions, and admin audit events.
3. **Broker–Worker Boundary (Mode B):** `ExecutionBroker` never passes `ReceiptStore` or the full `SecretsBroker` to workers. `WorkerExecutionRequest` carries `tenant_id`, `approval_context_hash`, and `correlation_id` in HMAC-authenticated `security_context`, verified by `WorkerRuntime` before tool dispatch.
4. **External Audit Boundary:** `AuditExportSink` (`JSONLFileAuditSink`, `WebhookAuditSink`) operates asynchronously/decoupled from execution via `export_to_sink_safe()`; export failures never alter execution outcomes or local receipt durability.

---

## 3. Component Responsibilities & Tenant Architecture

- **`actentra_core.identity`:** `CallerContext` (`tenant_id`, `org_id`, `team_id`, `app_id`, `roles`), `EnterpriseRole` RBAC, `DelegationRegistry` (same-tenant by default; `cross_tenant_allowed` requires explicit `platform:admin` authorization), and `verify_oidc_jwt_rs256()`.
- **`actentra_core.envelope` & `adapters`:** `ActionEnvelope.tenant_id` and `compute_approval_context_hash()` bind non-default tenants into approval hashes; `AdapterRequest` and `GatewayProtocol v1` reject tenant substitution.
- **`actentra_core.policy`:** `evaluate_scoped_policies()` composes `organization` → `tenant` → `team` → `application` → `agent` → `environment` bindings with mandatory deny-overrides.
- **`actentra_core.receipts`:** Single-node SQLite WAL persistence with `tenants`, `role_assignments`, `admin_audit_events`, `policy_versions`, `approval_decisions`, and `retention_policies` tables, plus `tenant_id` columns/indexes on operational tables.
- **`actentra_core.config`:** `DeploymentProfile` (`local_dev`, `local_gateway`, `controlled_pilot`, `external_production`), `EnterpriseConfig`, and fail-closed `validate_startup_config()`.

---

## 4. Deployment Models

| Profile | Intended Use | Security Guarantees | Limitations |
|---|---|---|---|
| `local_dev` | Local SDK / prototyping | Deterministic policy, local hash chain | Single-process Mode A is not isolated from malicious Python code |
| `local_gateway` | Single-host local daemon | HTTP auth, isolated broker/worker | Single-node SQLite; local filesystem anchor |
| `controlled_pilot` | Internal team / pilot | Mandatory auth, `KeyRing` + `CheckpointAnchor`, SoD, `tenant_id` | Single-node SQLite; no active-active HA |
| `external_production` | Production single-node | Mandatory `isolated_broker=True`, TLS on non-loopback, off-host anchor | Single-node production only; multi-node HA deferred |

---

## 5. Limitations

- **Single-Node Persistence:** SQLite WAL and in-memory `OperationalMetrics` / `PolicyEngine` support single-node deployments. Multi-node active-active HA requires shared consensus/storage and is deferred.
- **Physical Tenant Isolation:** Logical tenant isolation is enforced in the shared control plane; per-tenant dedicated broker/DB deployments are an operator deployment choice.
- **Linux Runtime:** `LinuxNamespaceSandbox` is type-checked and fail-closed on non-Linux hosts; Linux kernel execution requires a Linux host.
