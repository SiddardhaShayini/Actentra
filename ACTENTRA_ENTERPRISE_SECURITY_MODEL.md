# Actentra Enterprise Security Model

**Scope:** Enterprise threat model, tenant isolation, privileged access, credential handling, audit integrity, failure semantics, and explicit claims vs. non-claims.

---

## 1. Enterprise Threat Model & Mitigations

| Threat | Control & Enforcement Point |
|---|---|
| **Cross-tenant IDOR / data leakage** | `tenant_id` derived from authenticated `CallerContext` (`resolve_authenticated_tenant_id`); enforced in `ReceiptStore` SQL `WHERE tenant_id = ?` across receipts, approvals, lifecycles, sessions, leases, roles, policies, and admin audit events. |
| **Tenant identity substitution** | `GatewayProtocol v1` (`parse_gateway_request`), `AdapterRequest` (`normalize_adapter_request`), `AppServices.submit_crossing`, and `WorkerRuntime` reject mismatched `tenant_id` fail-closed. |
| **Self-privilege escalation / admin abuse** | `AppServices.assign_role()` blocks self-assignment (`denied_self_escalation`), blocks `org_admin` from granting `security_admin`, and bars agents from `ADMIN_ONLY_ROLES`. |
| **Unauthorized / unsafe policy activation** | Immutable `policy_versions` require `validate` → `submit` → `approve` (SoD in pilot/prod) → `activate` (optimistic concurrency); `unsafe` versions cannot be activated or rolled back to. |
| **Self-approval / stale approval replay** | `resolve_approval()` blocks requester self-approval; `compute_approval_context_hash()` binds `tenant_id`, identity, delegation, provenance, and `policy_version`; `revoke_approval()` invalidates unconsumed approvals. |
| **Credential leakage / expired secrets** | `SecretsBroker` enforces TTL, revocation, tenant, and tool scope; `sanitize_operational_data()` and `SecretsBroker.redact()` scrub secrets from operational events and metrics. |
| **Audit tampering / export failure impact** | SQLite SHA-256 hash chain (`entry_hash` binds non-default `tenant_id`) + `SignedCheckpoint`; `export_to_sink_safe()` decouples external SIEM failures from execution outcomes. |

---

## 2. Explicit Security Claims

1. **Authenticated Tenant Binding:** In `CONTROLLED_PILOT` and `EXTERNAL_PRODUCTION`, missing or conflicting `tenant_id` fails closed; agent-supplied `tenant_id` fields never override transport-authenticated identity.
2. **Server-Side RBAC & SoD:** Administrative endpoints (`/v1/admin/*`) and `AppServices` enforce explicit `EnterpriseRole` / scope checks, SoD on role assignment, policy approval, and crossing approval, and durable `admin_audit_events`.
3. **Audit Integrity & Access Accountability:** Receipt hash-chain verification (`verify_log`) preserves pre-Phase 6 compatibility while binding non-default `tenant_id`, and audit queries/exports are themselves audited.
4. **Truthful Failure Semantics:** Broker/worker crashes and timeouts preserve `unknown` / `reconciliation_required` states across restarts.

---

## 3. Explicit Non-Claims & Limitations

1. **No Multi-Node Active-Active HA:** Single-node SQLite WAL is the supported persistence model; distributed consensus/locking is not implemented.
2. **No Live OIDC Discovery Client:** `verify_oidc_jwt_rs256()` verifies RS256 JWTs offline against a configured RSA public key PEM; live JWKS HTTP discovery is deferred.
3. **No OS Isolation in Mode A:** In-process Python callers in Mode A share memory with `Boundary`.
4. **No Regulatory Certification Claim:** Technical controls support organizational governance but do not constitute independent compliance certification (e.g., SOC 2, ISO 27001, HIPAA).
5. **Windows DPAPI Scope:** Local DPAPI secret encryption is Windows-only; Linux hosts rely on env/in-memory or a custom `SecretProvider`.
