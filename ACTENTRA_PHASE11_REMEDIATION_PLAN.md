# Actentra — Phase 11: Targeted Security Remediation Plan

**Baseline `main` Commit:** `876de1e9d8dbd72bee8a4ec78d166de0a2259d0b` (`876de1e`, PR #24)  
**Branch:** `security/phase11-targeted-remediation`  
**Primary Reference:** [`ACTENTRA_PHASE10_INDEPENDENT_SECURITY_REAUDIT.md`](file:///d:/Actentra/ACTENTRA_PHASE10_INDEPENDENT_SECURITY_REAUDIT.md)

---

## 1. Phase 10 Reporting Discrepancy Reconciliation

In [`ACTENTRA_PHASE10_INDEPENDENT_SECURITY_REAUDIT.md`](file:///d:/Actentra/ACTENTRA_PHASE10_INDEPENDENT_SECURITY_REAUDIT.md), Section 1 states "19 of the original 28 findings" while its parenthetical enumeration and Section 6 verification matrix list **20** findings as `FIXED AND INDEPENDENTLY VERIFIED` (`F-03`, `F-04`, `F-05`, `F-06`, `F-07`, `F-08`, `F-10`, `F-11`, `F-12`, `F-14`, `F-15`, `F-16`, `F-17`, `F-18`, `F-19`, `F-21`, `F-22`, `F-23`, `F-25`, `F-26`).

Reconciled breakdown across all 28 original Phase 7 findings:
- `FIXED AND INDEPENDENTLY VERIFIED`: **20** (`F-03`–`F-08`, `F-10`–`F-12`, `F-14`–`F-19`, `F-21`–`F-23`, `F-25`–`F-26`)
- `FIXED WITH LIMITATIONS`: **2** (`F-09`, `F-24`)
- `PARTIALLY FIXED`: **3** (`F-01`, `F-02`, `F-20`)
- `REGRESSION INTRODUCED`: **1** (`F-13` / `P10-REG-01`)
- `NOT TESTED` (natively): **2** (`F-27`, `F-28`)
- **Total:** `20 + 2 + 3 + 1 + 2 = 28`.

---

## 2. Stage-to-Finding Remediation Plan

### Stage 11A — Identity and Tenant Isolation (`P0`)

#### `NEW-01` (High): mTLS Tenant & Organization Identity Loss
- **Affected Source Files:** [`core/actentra_core/identity.py`](file:///d:/Actentra/core/actentra_core/identity.py) (`resolve_http_caller_context`, `_bind_transport_identity`)
- **Root Cause:** Pure mTLS (`cert_binding is not None and not has_server_auth`) and shared `expected_token` + mTLS (`cert_binding is not None`) construct `CallerContext` without passing `tenant_id=cert_binding.tenant_id` or `org_id=cert_binding.org_id`. Additionally, `_bind_transport_identity()` uses `cert_binding.org_id or ctx.org_id` without rejecting conflicting non-None `org_id` values.
- **Security Invariant:** Every authenticated mTLS path must preserve `cert_binding.tenant_id` and `cert_binding.org_id`, reject conflicting non-default `tenant_id` or `org_id`, and never allow untrusted headers to substitute tenant/org identity.
- **Proposed Remediation:** Propagate `tenant_id=cert_binding.tenant_id` and `org_id=cert_binding.org_id` in both shared-token+mTLS and pure-mTLS branches; in `_bind_transport_identity()`, reject conflicting non-None `cert_binding.org_id != ctx.org_id` with `IdentitySecurityError`.
- **Regression Tests:** Pure mTLS with non-default `tenant_id` & `org_id`; shared-token+mTLS with non-default `tenant_id` & `org_id`; `org_id` mismatch rejection; header spoofing rejection; downstream `AppServices` tenant propagation.
- **Acceptance Criteria:** Pure mTLS, shared-token+mTLS, and `token_principals`+mTLS produce consistent tenant/org-bound `CallerContext`s.
- **Dependencies:** None.

#### `NEW-02` (High): Delegation Scope Widening (`allowed_agents`)
- **Affected Source Files:** [`core/actentra_core/identity.py`](file:///d:/Actentra/core/actentra_core/identity.py) (`resolve_http_caller_context`, helper `_intersect_allowed_agents`)
- **Root Cause:** Both configured-delegation and dynamic-delegation branches set `new_allowed = tuple(grant.allowed_agents)` (and dev-token branch uses `tuple(grant.allowed_agents) or (agent_name,)`), replacing rather than intersecting `ctx.allowed_agents`. A restricted caller (`("agent-a",)`) presenting a wider grant (`("*",)`) escalates to `("*",)`.
- **Security Invariant:** Delegation must strictly attenuate authority: `effective_allowed_agents = intersect(parent_allowed_agents, grant.allowed_agents)`.
- **Proposed Remediation:** Add `_intersect_allowed_agents(base_agents, grant_agents)` handling `"*"` as the identity element (`"*"` intersected with `X` yields `X`; empty intersection yields `()`), and apply it across all delegation branches in `resolve_http_caller_context()`.
- **Regression Tests:** Restricted caller `("agent-a",)` + grant `("*",)` -> `("agent-a",)`; `("agent-a", "agent-b")` + `("agent-b", "agent-c")` -> `("agent-b",)`; disjoint sets -> `()`; nested delegation.
- **Acceptance Criteria:** No delegated context can acquire `allowed_agents` beyond its parent/caller context.
- **Dependencies:** None.

#### `NEW-03` (High): Cross-Tenant External Crossing Operations
- **Affected Source Files:** [`gateway/actentra_gateway/services.py`](file:///d:/Actentra/gateway/actentra_gateway/services.py) (`claim_crossing_for_execution`, `record_external_outcome`, `execute_approved_crossing`)
- **Root Cause:** None of these three methods call `self._resolve_tenant_scope(caller_context)` or verify `caller_context.tenant_id == dec_rec.tenant_id`.
- **Security Invariant:** Multi-tenant isolation: a caller in `tenant-b` must never claim, execute, or record outcomes for a crossing belonging to `tenant-a`.
- **Proposed Remediation:** Enforce tenant ownership (`caller_context.tenant_id == dec_rec.tenant_id`, using `_resolve_tenant_scope(caller_context)` when `caller_context` is provided) in `claim_crossing_for_execution()`, `record_external_outcome()`, and `execute_approved_crossing()`, failing closed with `forbidden` / `not_found` without leaking cross-tenant details.
- **Regression Tests:** Same-tenant claim/execute/outcome succeeds; cross-tenant (`tenant-b` on `tenant-a`) fails closed on all three methods; concurrent cross-tenant attempts fail closed.
- **Acceptance Criteria:** All three `AppServices` operations enforce tenant ownership consistently.
- **Dependencies:** `NEW-01`.

---

### Stage 11B — Approval Lifecycle Integrity (`P0`)

#### `P10-REG-01` (High, Regression): `claim_crossing_for_execution` Consuming Approval Breaks `record_external_outcome`
- **Affected Source Files:** [`gateway/actentra_gateway/services.py`](file:///d:/Actentra/gateway/actentra_gateway/services.py), [`core/actentra_core/receipts.py`](file:///d:/Actentra/core/actentra_core/receipts.py)
- **Root Cause:** Phase 9 `F-13` transitions `pending_approvals.status` from `'approved'` to `'consumed'` inside `claim_crossing_for_execution()`. When the external executor subsequently calls `record_external_outcome()`, `services.py:2369` rejects it because `p.status != "approved"`.
- **Security Invariant:** Single-use approval consumption (no replay or concurrent double-claim) AND valid `ASK`-approved external execution must complete outcome recording when presenting the bound `ExecutionClaim`, while failed/indeterminate execution never fabricates success.
- **Proposed Remediation:**
  1. Keep atomic `'approved' -> 'consumed'` reservation in `claim_crossing_for_execution()` (preserving `F-13` single-use concurrency/replay protection).
  2. In `record_external_outcome()`, require `claim_id` whenever `dec_rec.verdict not in ("allow", "allow_with_constraints")` (even if `caller_context is None`), and allow `p.status == "consumed"` **only** when a valid, unconsumed, non-expired `ExecutionClaim` bound to `crossing_id`, `canonical_hash`, `executor_principal_id`, `session_id`, and `approval_or_warrant_id == crossing_id` is verified and consumed atomically.
  3. Ensure `execute_approved_crossing()` also uses atomic approval consumption (`claim_approval_for_execution()`).
- **Regression Tests:** Full 14-case approval lifecycle suite (valid ASK external execution + outcome, failed outcome, concurrent claim race, replay, expired, frozen, invalid claim, crash/recovery, cross-tenant).
- **Acceptance Criteria:** Valid ASK-approved external crossings succeed end-to-end; all replay/concurrent/invalid/cross-tenant/frozen/expired attempts fail closed.
- **Dependencies:** `NEW-03`.

---

### Stage 11C — Scoped Policy and HTTP Security (`P1`)

#### `NEW-04` (Medium): Scoped Policy Evaluation Bypass in `record_external_outcome()`
- **Affected Source Files:** [`gateway/actentra_gateway/services.py`](file:///d:/Actentra/gateway/actentra_gateway/services.py), [`core/actentra_core/policy.py`](file:///d:/Actentra/core/actentra_core/policy.py)
- **Root Cause:** `AppServices.record_external_outcome()` calls `self.boundary.engine.evaluate(env, record_rate_limit=False)` instead of `self._evaluate_with_scoped_policies(env, record_rate_limit=False)`. Additionally, `_scoped_engines` in `evaluate_scoped_policies()` does not attach `budget_tracker.set_receipt_store(self.boundary.receipt_store)` and omits `tenant_id` from the cache key.
- **Security Invariant:** External outcome recording must enforce the exact same composed scoped policy constraints (`require_postcondition`, `require_claim`) as crossing submission, with persistent budget attachment and tenant-isolated engine caching.
- **Proposed Remediation:** Parameterize `_evaluate_with_scoped_policies(envelope, *, record_rate_limit: bool = True)`, call it in `record_external_outcome()`, include `envelope.tenant_id` in `_scoped_engines` cache keys, and attach `self.boundary.receipt_store` to newly created scoped `PolicyEngine.budget_tracker`s.
- **Regression Tests:** Tenant-scoped `require_postcondition` / `require_claim` blocks unverified `record_external_outcome()`; invalid scoped policy fails closed; multi-tenant rate-limit/engine cache isolation.
- **Acceptance Criteria:** External outcome recording cannot bypass tenant-scoped policy constraints.
- **Dependencies:** `NEW-03`, `P10-REG-01`.

#### `NEW-05` (Medium): `ScopedHTTPExecutor` Redirect Secret Leak & Empty `allowed_hosts=[]` Bypass
- **Affected Source Files:** [`executors/actentra_executors/http.py`](file:///d:/Actentra/executors/actentra_executors/http.py) (`SSRFSafeRedirectHandler.redirect_request`, `ScopedHTTPExecutor._check_host_allowed`)
- **Root Cause:** (1) `SSRFSafeRedirectHandler` only strips `authorization`, `proxy-authorization`, `cookie` on cross-origin redirects, forwarding custom secret headers (`x-api-key`, `x-auth-token`, `api-key`, or any header whose value came from `SecretsBroker`). (2) `_check_host_allowed` uses `if constraint_rules and ...`, treating `constraints["allowed_hosts"] = []` as unconstrained.
- **Security Invariant:** Cross-origin redirects must never leak standard or custom secret headers; explicit empty `allowed_hosts=[]` must deny all hosts.
- **Proposed Remediation:** Pass `secret_header_names` (headers containing `${SECRET:...}` or sensitive auth header names `authorization`, `proxy-authorization`, `cookie`, `x-api-key`, `x-auth-token`, `x-secret-*`, `api-key`) to `SSRFSafeRedirectHandler` and strip them from `headers` and `unredirected_hdrs` on cross-origin redirects; in `_check_host_allowed`, check `if "allowed_hosts" in constraints and constraints["allowed_hosts"] is not None:` so `[]` denies all hosts.
- **Regression Tests:** Same-origin vs cross-origin vs multi-hop redirect with `Authorization` and `X-Api-Key`; `allowed_hosts=[]` denies all; `allowed_hosts=None` vs populated; redirect to unauthorized host.
- **Acceptance Criteria:** No secret header leaks cross-origin; `allowed_hosts=[]` fails closed.
- **Dependencies:** None.

---

### Stage 11D — Native Linux and macOS Isolation Verification (`P1`)

#### `F-27` (Linux Landlock) & `F-28` (macOS Seatbelt)
- **Affected Source Files:** [`.github/workflows/ci.yml`](file:///d:/Actentra/.github/workflows/ci.yml) (and/or dedicated native isolation workflow), [`tests/unit/test_phase3_isolated_gateway.py`](file:///d:/Actentra/tests/unit/test_phase3_isolated_gateway.py) / [`tests/security_phase11/`](file:///d:/Actentra/tests/security_phase11)
- **Root Cause:** Phase 9 and Phase 10 ran only on Windows 11; native `ubuntu-latest` (Landlock) and `macos-latest` (`sandbox-exec` Seatbelt) enforcement tests have not been executed and verified.
- **Security Invariant:** Claimed OS-level isolation must be verified on native Linux and macOS runners with real denied operations (not mocks or silent skips).
- **Proposed Remediation:** Add explicit native sandbox enforcement tests for Linux Landlock and macOS Seatbelt, and configure GitHub Actions workflows with separate platform jobs that run them explicitly, record OS/kernel/ABI/architecture metadata, and fail if required native isolation checks are silently skipped.
- **Acceptance Criteria:** Native CI jobs on `ubuntu-latest` and `macos-latest` execute real OS-level confinement checks and produce verifiable logs.
- **Dependencies:** GitHub Actions runner execution.
