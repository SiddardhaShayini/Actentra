# Actentra Security Remediation — Stage 3: Taint Authorization and Delegated-Agent Attenuation

**Repository:** `https://github.com/SiddardhaShayini/Actentra`  
**Branch:** `security/fix-identity-taint-and-delegation`  
**Baseline `main` SHA:** `95d3c404e80bf17361e3ff501062bb1384816a0d` (`95d3c40`, Merge pull request #29 from `SiddardhaShayini/security/fix-idempotency-freeze-revalidation`)

---

## Executive Summary

This phase independently investigated two identity-related audit findings:

| Finding | Classification | Runtime Impact Demonstrated? | Action Taken |
|---|---|---|---|
| **Finding A:** `Boundary.set_session_taint("trusted", ...)` cleared persisted taint when caller context was absent | Confirmed runtime authorization bypass | **Yes** — reproduced clearing `"untrusted"` to `"trusted"` with no `caller_context` | **Fixed** fail-closed operator + `taint:clear` authorization with audit warning |
| **Finding B:** `_attenuate_delegated_agents(("agent-a",), ("agent-b",))` returned `("agent-b",)` | Helper-level semantics clarification (not an unauthorized widening exploit) | **No unauthorized widening found** — explicit `grant_agents` is validated against the delegator in `DelegationRegistry.register_grant()`, and intersecting with the delegatee's `base_agents` breaks legitimate delegation (e.g. Alice → Bob) | **Documented & hardened** empty-base wildcard handling, deduplication, and explicit docstring; full tests added |

---

## Part A — Taint Clearing Authorization

### 1. Root Cause
In `sdk/python/actentra/boundary.py`, `Boundary.set_session_taint()` previously checked:
```python
if ctx is not None and not (
    ctx.is_trusted_operator
    or ctx.has_scope("taint:clear")
    or ctx.has_scope("operator:*")
):
    raise IdentitySecurityError(...)
```
This failed in two ways:
1. **Fail-open on missing context:** When both the supplied `caller_context` and `self._caller_context` were `None`, `if ctx is not None` was skipped and taint was cleared in memory and SQLite.
2. **Permissive `or` check:** An authenticated operator without `taint:clear` (or `operator:*` / `*` / `system:admin`) could clear taint solely because `ctx.is_trusted_operator` was `True`.

### 2. Pre-Fix Reproduction
On baseline `95d3c40`:
```text
A BEFORE clear: untrusted
A AFTER clear (no ctx): trusted
```

### 3. Fix Implemented (`sdk/python/actentra/boundary.py`)
- Imported `logging` and required **all three** conditions when `clean in ("trusted", "clean", "")`:
  1. `ctx is not None`
  2. `ctx.authenticated and ctx.is_trusted_operator`
  3. `ctx.has_scope("taint:clear") or ctx.has_scope("operator:*")` (note: `has_scope()` also honors `*`, `system:admin`, and `taint:*`).
- On denial, emits a warning to logger `actentra.security` with `session_id`, `principal_id`, and caller identity, and raises `IdentitySecurityError("Only authorized operators with 'taint:clear' scope can clear or reset security taint")` without mutating `self._session_taints` or `self._store`.

### 4. Regression Tests (`tests/security/test_taint_clear_authorization.py`)
- Missing caller context for `"trusted"`, `"clean"`, and `""` (asserts denial, persisted taint unchanged in memory and SQLite, and warning log emitted).
- Agent caller (even holding `taint:clear`), `HUMAN_APPROVER` caller (even holding `taint:clear`), unauthenticated caller claiming operator + `*`, and authenticated operator without `taint:clear` scope — all denied without mutating persisted taint.
- Authenticated operator with `taint:clear` (explicit parameter) and `operator:*` (boundary-bound context) — allowed and clears both session and principal taint.

---

## Part B — Delegated-Agent Allowlist Attenuation

### 1. Root Cause Investigation & Runtime Impact Assessment
We inspected `_attenuate_delegated_agents()` and all three of its call sites in `core/actentra_core/identity.py` (`resolve_http_caller_context()`), `DelegationRegistry.register_grant()`, `CallerContext.is_agent_allowed()`, and `core/actentra_core/warrants.py`.

**Key finding:** The helper's arguments do **not** represent two restrictions on the same principal:
- `base_agents` is the **delegatee's** own ambient allowlist (e.g. `bob`'s token has `allowed_agents=("bob",)`).
- `grant_agents` is the **delegator-authorized** grant allowlist (e.g. `alice` grants `("alice",)` to `bob`).

In `DelegationRegistry.register_grant()` (`core/actentra_core/identity.py`), every agent in `allowed_agents` is already enforced against:
- `delegator.is_agent_allowed(a)` (a delegator cannot grant an agent they cannot represent).
- `parent_grant.is_agent_allowed(a)` (a nested child grant cannot widen beyond its parent grant).

**Empirical proof from full pytest run:** An initial attempt to intersect `base_agents` and `grant_agents` caused **3 existing legitimate delegation tests to fail**:
1. `test_act01_original_exploit_prevented` (`bob` with `("bob",)` could no longer use Alice's grant `("alice",)`).
2. `test_phase1_identity_hardening.py:387` (`assert ctx.is_agent_allowed("alice") is True` failed).
3. `test_adversarial_revoked_or_invalid_delegation` (`child-agent` could no longer advance handoff as `parent-agent` before revocation; returned `403` instead of `200`).

**Warrant execution path:** `Warrant` (`core/actentra_core/warrants.py`) does **not** call `_attenuate_delegated_agents()`. `Boundary._check_warrant()` calls `verify_warrant(..., expected_holder=effective_agent)`, which enforces exact holder binding independently.

**Conclusion for Finding B:** Returning `("agent-b",)` from `_attenuate_delegated_agents(("agent-a",), ("agent-b",))` is **not** an unauthorized escalation when backed by a valid, delegator-authorized grant; it is required for Actentra's delegation model. The real security invariants are enforced by `register_grant()` (delegator and parent-chain validation) and by wildcard/empty handling in `_attenuate_delegated_agents()`.

### 2. Hardening Implemented (`core/actentra_core/identity.py`)
Updated `_attenuate_delegated_agents()` to:
- Document the exact `base_agents` (delegatee) vs. `grant_agents` (delegator-authorized) semantics.
- Return `()` when `grant_agents` is empty (deny-all, never unrestricted).
- Return `()` when `"*" in grant_agents` and `not base_agents` (empty base with wildcard grant stays empty).
- Never widen a restricted `base_agents` into `"*"` when `"*" in grant_agents` (preserves `tuple(dict.fromkeys(base_agents))`).
- Deduplicate explicit non-empty `grant_agents` with `tuple(dict.fromkeys(grant_agents))`.

### 3. Regression Tests (`tests/security/test_delegation_agent_attenuation.py`)
- 11 parametrized cases for `_attenuate_delegated_agents()` (explicit replacement, equal, deduplication, unrestricted/restricted combinations, empty grant/base, wildcard mixed with explicit entries).
- `DelegationRegistry.register_grant()` rejects unauthorized delegator grants and nested chain widening (`Delegation agent violation`).
- Runtime `resolve_http_caller_context()`: legitimate Alice → Bob grant allows `alice` and rejects `charlie`; wildcard grant from operator does not widen restricted delegatee `("bob",)`.
- Warrant holder binding test via `Boundary.dry_run(..., warrant=...)`: bound holder `agent-a` succeeds, `agent-b` is rejected with `ActionBlockedError` (`warrant:invalid`).

---

## Validation Results

All checks below were executed on `security/fix-identity-taint-and-delegation` after the final code edit:

- **Ruff:** `.\.venv\Scripts\python.exe -m ruff check core executors gateway sdk cli tests setup.py` → `All checks passed!`
- **Strict Mypy:** `.\.venv\Scripts\python.exe -m mypy` → `Success: no issues found in 63 source files`
- **Full Pytest Suite:** `.\.venv\Scripts\python.exe -m pytest -o addopts= -q -rs` → `689 passed, 14 skipped in 105.95s (0:01:45)` (0 failed; the 14 skipped tests are the optional `httpx` live Ollama test, unprivileged Windows symlink/junction tests, and Linux/macOS/POSIX-only tests).

---

## Remaining Limitations & Compatibility Notes
- **Finding A:** Any caller clearing session/principal taint must now be an authenticated operator with `taint:clear` (or `operator:*` / `*` / `system:admin` / `taint:*`). Existing test suites using `scopes=("*",)` continue to pass unchanged.
- **Finding B:** No change to the legitimate Alice → Bob delegation contract. Because `base_agents` and `grant_agents` play distinct roles, callers of `_attenuate_delegated_agents()` must continue ensuring `grant_agents` has been validated by `DelegationRegistry.register_grant()` (or equivalent signed-grant verification).
