# Actentra Delegation Model (Phase 4)

## 1. Overview

Delegation in Actentra represents an **explicit, bounded, attenuated, and revocable** transfer of authority from one authenticated principal (`delegator_id`) to another (`delegatee_id`).

---

## 2. Versioned Delegation Structure (`DelegationGrant`)

Defined in [identity.py](file:///d:/Actentra/core/actentra_core/identity.py):

- **Identity & Chain:** `grant_id`, `delegator_id`, `delegatee_id`, `parent_grant_id`, `original_principal_id`, `depth`, `max_depth`, `allow_subdelegation`.
- **Attenuated Permissions:**
  - `scopes`: API/gateway scopes (e.g., `crossings:propose`, `crossings:execute`).
  - `allowed_agents`: Permitted agent identifiers.
  - `allowed_tools`: Tool patterns (e.g., `fs.read`, `fs.*`).
  - `allowed_verbs`: Action verbs (e.g., `read`, `write`).
  - `allowed_resources`: Resource patterns (e.g., `path:/workspace/**`).
  - `policy_constraints`: Optional policy constraint metadata.
- **Lifecycle & Integrity:** `version` (`1` or `2`), `issued_at`, `expires_at`, `issuer`, `audience`, `nonce`, `signature` (Ed25519 over canonical JSON `payload_bytes()`), `revoked`, `revoked_at`, `revoked_by`, `revocation_reason`.

---

## 3. Mandatory Attenuation & Chain Validation Rules

Both `DelegationRegistry.register_grant()` and `issue_signed_delegation_grant()` enforce:

1. **Authenticated Delegator:** Unauthenticated callers cannot delegate.
2. **No Reserved Targets / No Self-Delegation:** Rejects reserved system identifiers and `delegatee_id == delegator_id`.
3. **No Privilege Escalation:**
   - Child `scopes` and `allowed_agents` must be subsets of the delegator's effective permissions.
   - When acting under a `parent_grant`, child `scopes`, `allowed_agents`, `allowed_tools`, `allowed_verbs`, `allowed_resources`, `expires_at`, and `max_depth` cannot exceed the parent grant.
4. **Explicit Sub-Delegation Gate:** If `parent_grant.allow_subdelegation is False` (or `depth >= max_depth`), sub-delegation fails closed.
5. **Cycle Detection:** Ancestor traversal rejects any cycle (`A -> B -> A` or cyclic `parent_grant_id`) during both registration and `validate_grant_binding()`.
6. **Action-Scope Enforcement:** `Boundary`, `ExecutionBroker`, and `DelegationRegistry.validate_grant_binding()` verify `is_action_allowed(tool=..., verb=..., resource=...)`.
7. **Approval Binding:** `compute_approval_context_hash()` (`v2`) binds `delegating_principal_id` and `delegation_grant_id` so an approval cannot be reused under a different delegation.

---

## 4. Revocation & Persistence

- `DelegationRegistry.revoke_grant()` authorizes only the delegator, an ancestor delegator, or a trusted operator, marks the grant revoked, and performs cycle-safe cascading revocation (`_cascade_revocation_under_lock()`) across all descendant grants.
- `ReceiptStore` provides `save_delegation_grant()`, `load_delegation_grants()`, and `mark_delegation_grant_revoked()` for SQLite persistence across restarts.

---

## 5. Documented Limitations

- **Resource pattern attenuation:** Narrowing `allowed_resources` checks child prefix containment against parent patterns using `match_resource_pattern()`; arbitrary multi-wildcard globs containing mid-path `*` or `?` are rejected conservatively rather than solved via general regex intersection.
- **Single-node revocation:** Revocation is immediate within the local `DelegationRegistry` and persisted in local SQLite; distributed multi-gateway revocation requires shared storage or short grant TTLs.
