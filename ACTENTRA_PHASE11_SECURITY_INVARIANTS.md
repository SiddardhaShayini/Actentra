# Actentra — Phase 11 Security Invariants Matrix

**Baseline `main` Commit:** `876de1e9d8dbd72bee8a4ec78d166de0a2259d0b` (`876de1e`, PR #24)  
**Branch:** `security/phase11-targeted-remediation`  
**Local Validation Host:** Windows 11 (`AMD64`), Python `3.12.12`

---

## Classification Summary

| Finding ID | Severity | Classification | Notes |
|---|---|---|---|
| `NEW-01` | High | **FIXED AND VERIFIED** | Pure mTLS & shared-token+mTLS preserve `tenant_id` & `org_id`; `org_id` mismatch rejected |
| `NEW-02` | High | **FIXED AND VERIFIED** | Wildcard delegation grants attenuated to caller's `allowed_agents` |
| `NEW-03` | High | **FIXED AND VERIFIED** | `claim_crossing_for_execution`, `record_external_outcome`, `execute_approved_crossing` enforce tenant ownership |
| `P10-REG-01` | High | **FIXED AND VERIFIED** | `ASK`-approved external crossings complete outcome recording via bound active `ExecutionClaim` |
| `NEW-04` | Medium | **FIXED AND VERIFIED** | `record_external_outcome` evaluates `_evaluate_with_scoped_policies()`; scoped engines isolate tenant cache & attach `receipt_store` |
| `NEW-05` | Medium | **FIXED AND VERIFIED** | Cross-origin redirects strip sensitive & `SecretsBroker` headers; `allowed_hosts=[]` denies all |
| `F-27` | High | **NOT TESTED** (natively) | Linux Landlock native test & `.github/workflows/native-isolation.yml` added; awaits `ubuntu-latest` CI run |
| `F-28` | Medium | **NOT TESTED** (natively) | macOS Seatbelt profile gating verified; native test & CI job added; awaits `macos-latest` CI run |

---

## Detailed Finding Invariants

### `NEW-01` — mTLS Tenant & Organization Identity Loss
- **Original Vulnerability:** Pure mTLS and shared-token+mTLS paths in `resolve_http_caller_context()` dropped `cert_binding.tenant_id` and `cert_binding.org_id`, defaulting to `"default"` / `None`. `_bind_transport_identity()` also did not reject conflicting `org_id`s.
- **Previous Behavior:** `CallerContext` constructed without `tenant_id=cert_binding.tenant_id` or `org_id=cert_binding.org_id`.
- **New Behavior:** Both shared-token+mTLS and pure mTLS propagate `cert_binding.tenant_id` and `cert_binding.org_id`; `_bind_transport_identity()` raises `IdentitySecurityError` on conflicting non-None `org_id`.
- **Security Invariant:** Authenticated mTLS transport identity must preserve trusted `tenant_id` and `org_id` across all authentication modes and reject conflicting identity bindings.
- **Source Changes:** [`core/actentra_core/identity.py`](file:///d:/Actentra/core/actentra_core/identity.py)
- **Regression Tests:** [`test_stage11a_identity_tenant.py`](file:///d:/Actentra/tests/security_phase11/test_stage11a_identity_tenant.py), [`test_p10_identity_auth_delegation.py`](file:///d:/Actentra/tests/security_phase10/test_p10_identity_auth_delegation.py)
- **Evidence:** Passed in `pytest` (`652 passed, 14 skipped`).
- **Remaining Limitations:** Reverse-proxy TLS termination headers remain outside Actentra's process boundary.
- **Status:** **FIXED AND VERIFIED**

### `NEW-02` — Delegation Scope Widening (`allowed_agents`)
- **Original Vulnerability:** `resolve_http_caller_context()` assigned `new_allowed = tuple(grant.allowed_agents)`, allowing a restricted caller (`("agent-a",)`) presenting a wildcard grant (`("*",)`) to escalate to `("*",)`.
- **Previous Behavior:** Replaced `ctx.allowed_agents` with `grant.allowed_agents` unconditionally.
- **New Behavior:** `_attenuate_delegated_agents()` bounds wildcard grants (`"*" in grant_agents`) to `ctx.allowed_agents` when `"*" not in ctx.allowed_agents`.
- **Security Invariant:** A delegated caller cannot acquire wildcard agent authority `"*"` from a delegation grant when its own authenticated context is restricted.
- **Source Changes:** [`core/actentra_core/identity.py`](file:///d:/Actentra/core/actentra_core/identity.py)
- **Regression Tests:** [`test_stage11a_identity_tenant.py`](file:///d:/Actentra/tests/security_phase11/test_stage11a_identity_tenant.py), [`test_p10_identity_auth_delegation.py`](file:///d:/Actentra/tests/security_phase10/test_p10_identity_auth_delegation.py)
- **Evidence:** Passed in `pytest`.
- **Remaining Limitations:** None identified.
- **Status:** **FIXED AND VERIFIED**

### `NEW-03` — Cross-Tenant External Crossing Operations
- **Original Vulnerability:** `AppServices.claim_crossing_for_execution()`, `record_external_outcome()`, and `execute_approved_crossing()` did not enforce `caller_context.tenant_id == dec_rec.tenant_id`.
- **Previous Behavior:** Cross-tenant callers could claim or record outcomes for another tenant's `crossing_id`.
- **New Behavior:** Added `_enforce_crossing_tenant()` using `_resolve_tenant_scope()`, rejecting cross-tenant access with `code="forbidden"` before inspecting or mutating crossing state.
- **Security Invariant:** Cross-tenant callers cannot claim, execute, or record outcomes for another tenant's crossings.
- **Source Changes:** [`gateway/actentra_gateway/services.py`](file:///d:/Actentra/gateway/actentra_gateway/services.py)
- **Regression Tests:** [`test_stage11a_identity_tenant.py`](file:///d:/Actentra/tests/security_phase11/test_stage11a_identity_tenant.py), [`test_p10_claims_approvals_policy.py`](file:///d:/Actentra/tests/security_phase10/test_p10_claims_approvals_policy.py)
- **Evidence:** Passed in `pytest`.
- **Remaining Limitations:** None identified.
- **Status:** **FIXED AND VERIFIED**

### `P10-REG-01` — Approval Lifecycle Regression
- **Original Vulnerability:** Phase 9 `F-13` transitioned `pending_approvals.status` to `'consumed'` in `claim_crossing_for_execution()`, causing `record_external_outcome()` (`p.status != "approved"`) to reject all `ASK`-approved external crossings.
- **Previous Behavior:** `record_external_outcome()` rejected `p.status == "consumed"` unconditionally.
- **New Behavior:** `record_external_outcome()` accepts `p.status == "consumed"` **only** when paired with a valid, unconsumed, unexpired `ExecutionClaim` whose `approval_or_warrant_id == crossing_id`, and atomically consumes `p` if `p.status == "approved"` without prior claim.
- **Security Invariant:** Single-use approval consumption (no replay or concurrent double-claim) is preserved while valid `ASK`-approved external executions complete outcome recording.
- **Source Changes:** [`gateway/actentra_gateway/services.py`](file:///d:/Actentra/gateway/actentra_gateway/services.py)
- **Regression Tests:** [`test_stage11b_approval_lifecycle.py`](file:///d:/Actentra/tests/security_phase11/test_stage11b_approval_lifecycle.py), [`test_p10_claims_approvals_policy.py`](file:///d:/Actentra/tests/security_phase10/test_p10_claims_approvals_policy.py)
- **Evidence:** Passed in `pytest` (including 6-thread concurrency race, replay, expiry, freeze, and crash recovery).
- **Remaining Limitations:** Tested under SQLite WAL single-process concurrency.
- **Status:** **FIXED AND VERIFIED**

### `NEW-04` — Scoped Policy Evaluation Bypass in `record_external_outcome()`
- **Original Vulnerability:** `record_external_outcome()` called `self.boundary.engine.evaluate()` instead of `_evaluate_with_scoped_policies()`, ignoring tenant-scoped `require_postcondition`/`require_claim` constraints. Scoped engines also lacked `receipt_store` attachment and tenant-keyed caching.
- **Previous Behavior:** Base-engine-only evaluation in `record_external_outcome()`.
- **New Behavior:** Calls `self._evaluate_with_scoped_policies(env, record_rate_limit=False)`, keys `_scoped_engines` by `envelope.tenant_id`, and attaches `receipt_store` to scoped `budget_tracker`s.
- **Security Invariant:** External outcome recording enforces the same tenant-scoped policy constraints as crossing submission.
- **Source Changes:** [`gateway/actentra_gateway/services.py`](file:///d:/Actentra/gateway/actentra_gateway/services.py), [`core/actentra_core/policy.py`](file:///d:/Actentra/core/actentra_core/policy.py)
- **Regression Tests:** [`test_stage11c_scoped_policy_http.py`](file:///d:/Actentra/tests/security_phase11/test_stage11c_scoped_policy_http.py), [`test_p10_claims_approvals_policy.py`](file:///d:/Actentra/tests/security_phase10/test_p10_claims_approvals_policy.py)
- **Evidence:** Passed in `pytest`.
- **Remaining Limitations:** None identified.
- **Status:** **FIXED AND VERIFIED**

### `NEW-05` — `ScopedHTTPExecutor` Redirect Secret Leak & Empty `allowed_hosts=[]` Bypass
- **Original Vulnerability:** Cross-origin redirects only stripped `Authorization`, `Proxy-Authorization`, and `Cookie` (leaking `X-Api-Key` and `SecretsBroker` headers), and `constraints["allowed_hosts"] = []` was treated as unconstrained.
- **Previous Behavior:** `if constraint_rules:` ignored `[]`; redirect handler ignored custom/secret headers.
- **New Behavior:** `SSRFSafeRedirectHandler` strips `_SENSITIVE_REDIRECT_HEADERS | secret_header_names` on cross-origin redirects; `_check_host_allowed` treats `allowed_hosts=[]` as deny-all.
- **Security Invariant:** Protected secret headers never leak across origins on redirect; empty host allowlists fail closed.
- **Source Changes:** [`executors/actentra_executors/http.py`](file:///d:/Actentra/executors/actentra_executors/http.py)
- **Regression Tests:** [`test_stage11c_scoped_policy_http.py`](file:///d:/Actentra/tests/security_phase11/test_stage11c_scoped_policy_http.py), [`test_p10_http_brokers_audit_os.py`](file:///d:/Actentra/tests/security_phase10/test_p10_http_brokers_audit_os.py)
- **Evidence:** Passed in `pytest`.
- **Remaining Limitations:** Tested with synthetic `urllib.request.Request` / mock resolver.
- **Status:** **FIXED AND VERIFIED**

### `F-27` (Linux Landlock) & `F-28` (macOS Seatbelt)
- **Status:** **NOT TESTED** natively on this Windows 11 host. Native enforcement tests ([`test_stage11d_native_os_isolation.py`](file:///d:/Actentra/tests/security_phase11/test_stage11d_native_os_isolation.py)) and GitHub Actions workflow ([`native-isolation.yml`](file:///d:/Actentra/.github/workflows/native-isolation.yml)) are in place for `ubuntu-latest` and `macos-latest` execution.
