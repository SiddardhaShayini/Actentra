# Actentra Enterprise Governance

**Scope:** Role-based access control, separation of duties, policy lifecycle, approval governance, tenant governance, and administrative auditing.

---

## 1. Roles and Permissions (`EnterpriseRole`)

| Role | Explicit Permissions (`ROLE_PERMISSIONS`) | Key Restrictions |
|---|---|---|
| `org_admin` | `tenants:manage`, `tenants:read`, `roles:assign`, `roles:revoke`, `roles:read`, `principals:manage`, `sessions:read`, `sessions:revoke`, `admin:audit:read` | Cannot assign `security_admin` without holding it; cannot self-escalate |
| `security_admin` | `system:freeze`, `system:unfreeze`, `credentials:revoke`, `keys:rotate`, `policies:approve`, `policies:activate`, `policies:rollback`, `policies:retire`, `policies:read`, `approvals:revoke`, `approvals:read`, `crossings:read`, `audit:verify`, `roles:read`, `admin:audit:read` | Cannot approve own policy drafts in pilot/prod |
| `policy_admin` | `policies:read`, `policies:write`, `policies:lint`, `policies:canary`, `policies:submit` | Cannot approve or activate policies; cannot freeze system |
| `operator` | `crossings:read`, `crossings:execute`, `crossings:approve`, `approvals:read`, `approvals:write`, `leases:*`, `handoffs:*`, `system:metrics`, `operator:access` | Cannot assign roles or rotate keys |
| `auditor` | `receipts:read`, `receipts:read_all`, `audit:verify`, `audit:export`, `policies:read`, `approvals:read`, `crossings:read`, `sessions:read`, `leases:read`, `observations:read`, `evidence:read`, `trace:read`, `admin:audit:read` | Strictly read-only; cannot mutate security state |
| `developer` | `crossings:submit`, `crossings:propose`, `crossings:simulate`, `crossings:read`, `policies:read`, `policies:lint`, `sessions:create`, `sessions:read` | Cannot approve own crossings or read other principals' receipts |
| `read_only` | `system:health`, `policies:read` | Read-only health & policy view |

**Agent Identity Separation:** `AUTHENTICATED_AGENT`, `DELEGATED_AGENT`, and `UNAUTHENTICATED_CALLER` cannot be assigned `ADMIN_ONLY_ROLES` (`org_admin`, `security_admin`, `policy_admin`, `auditor`), and `CallerContext.has_scope()` ignores admin roles for agent principal types.

---

## 2. Policy Lifecycle Governance

1. **Draft (`create_policy_draft`):** Creates an immutable `policy_versions` row (`status='draft'`). Never active.
2. **Validation (`validate_policy_draft`):** Parses YAML via `load_policy_yaml()` and runs `lint_policy()`; transitions `draft` → `validated`. Invalid YAML fails closed.
3. **Submission (`submit_policy_for_approval`):** Transitions `validated` → `pending_approval`.
4. **Approval (`approve_policy_version`):** Transitions `pending_approval` → `approved`. In `CONTROLLED_PILOT` and `EXTERNAL_PRODUCTION`, enforces SoD (`approved_by != created_by`).
5. **Activation (`activate_policy_version`):** Transitions `approved` → `active` inside a `BEGIN IMMEDIATE` transaction with optimistic concurrency (`expected_active_version_num`), retiring the prior active version and reloading `Boundary`.
6. **Rollback (`rollback_policy_version`):** Reactivates a previously `retired`, `rolled_back`, or `approved` version. Rollback to `draft` or `unsafe` (`mark_policy_unsafe`) is blocked.
7. **Scoped Composition:** `evaluate_scoped_policies()` evaluates `organization` → `tenant` → `team` → `application` → `agent` → `environment` with mandatory deny-overrides.

---

## 3. Approval Governance

- **Context Binding:** `compute_approval_context_hash()` binds `canonical_hash`, `provenance`, `max_taint`, `intent`, `policy_version`, principal/delegation IDs, and non-default `tenant_id`.
- **Separation of Duties:** `AppServices.resolve_approval()` rejects self-approval when `requester_id` matches `caller_context.authenticated_identity`.
- **Multi-Approver Quorum:** `pending_approvals.required_approvals` tracks distinct approver votes in `approval_decisions`; status transitions to `approved` only once quorum is met.
- **Pre-Execution Revocation:** `AppServices.revoke_approval()` marks unconsumed approvals `revoked`, clears in-memory grants, transitions lifecycle to `failed`, and records `approval_decisions` + `admin_audit_events`.

---

## 4. Tenant & Administrative Audit Governance

- All role assignments/revocations, denied self-escalations, policy lifecycle transitions, approval revocations, retention updates, key rotations, and audit queries/exports (`audit:query`, `audit:export`) are recorded in `admin_audit_events` with `tenant_id`, `actor_principal_id`, `action`, `target_id`, and `outcome`.
- Retention policies (`retention_policies` table) enforce `min_retention_days` and `legal_hold` via `check_retention_allows_purge()`.
