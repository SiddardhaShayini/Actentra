# Actentra Security Remediation — Stage 2: Idempotency and Freeze Revalidation

**Repository:** `https://github.com/SiddardhaShayini/Actentra`  
**Branch:** `security/fix-idempotency-freeze-revalidation`  
**Baseline `main` SHA:** `7f3bac6a3379d0ceb095723bb8c8fe135a3c5464` (`7f3bac6`, Merge pull request #28 from `SiddardhaShayini/security/fix-canonical-operation-identity`)

---

## 1. Root Cause

A completed idempotency-cache entry (`cached_idemp.status == "completed"`) was returned early before evaluating the current boundary security state (`Boundary.freeze()` or updated policy restrictions).

Specifically, `register_idempotency_key` has two runtime call sites:
1. `Boundary._execute_internal()` in `sdk/python/actentra/boundary.py`
2. `AppServices.submit_crossing()` in `gateway/actentra_gateway/services.py`

When a request matched an existing completed idempotency entry, both paths returned the cached result immediately without re-evaluating the envelope against the current policy engine (including freeze state and any newly reloaded or tightened policy rules). Additionally, in `AppServices.submit_crossing()`, `validate_operation_identity` ran after `register_idempotency_key`, allowing a cached lookup before operation identity validation.

---

## 2. Attack Reproduction (Pre-Fix)

On baseline `7f3bac6`:
1. Execute an authorized write operation with an idempotency key (`Boundary.run()`).
2. Call `b.freeze()`.
3. Replay the exact canonical request with the same idempotency key.

**Pre-fix observed behavior:**
```text
BEFORE FIX r2: True allow {'path': ..., 'written_bytes': 2}
```
The replayed request bypassed `Boundary.freeze()` and returned the cached successful result instead of being denied.

---

## 3. Replay Lifecycle & Security Invariant

**Security Invariant:**
> A completed idempotency-cache entry must never bypass the current freeze state or current policy restrictions. Before returning any cached result, the current authorization decision must be re-evaluated (`record_rate_limit=False`) against the current security state, and any non-permitting verdict must deny the replay without re-executing the underlying operation.

**Replay Lifecycle:**
1. Validate operation identity (`validate_operation_identity` in `AppServices.submit_crossing()`).
2. Perform idempotency registration / lookup (`register_idempotency_key`), preserving canonical payload conflict detection (`IdempotencyConflictError`) and principal binding.
3. If `cached_idemp.status == "completed"`:
   - Re-evaluate the constructed `envelope` against the current policy engine with `record_rate_limit=False`.
   - If `not decision.verdict.permits_execution`, deny the replay (`ActionBlockedError` in `Boundary._execute_internal()`; blocked response with `executed=False`, `allowed=False`, `cached=False` in `AppServices.submit_crossing()`).
   - If permitted, return the cached result without re-executing the underlying operation.

Using live re-evaluation with `record_rate_limit=False` avoids stale epoch tracking across independent state transitions (`freeze()`, `unfreeze()`, `reload_policy()`, scoped policy updates) while ensuring authorized retries do not double-charge rate-limit budgets or duplicate side effects.

---

## 4. Implementation Details

### `sdk/python/actentra/boundary.py`
In `Boundary._execute_internal()`, before returning a `cached_idemp.status == "completed"` result:
- Evaluates `reval_decision = self._engine.evaluate(envelope, record_rate_limit=False)`.
- If `not reval_decision.verdict.permits_execution`, raises `ActionBlockedError(reval_decision, envelope.crossing_id)`.

### `gateway/actentra_gateway/services.py`
In `AppServices.submit_crossing()`:
- Moved `validate_operation_identity` before `register_idempotency_key`.
- On `cached_idemp.status == "completed"`, evaluates `reval_dec = self._evaluate_with_scoped_policies(envelope, record_rate_limit=False)`.
- If `not reval_dec.verdict.permits_execution`, returns a blocked response (`verdict=reval_dec.verdict.value`, `rule_id=reval_dec.rule_id`, `reason=reval_dec.reason`, `executed=False`, `allowed=False`, `cached=False`).

---

## 5. Regression Tests

Added `tests/security/test_idempotency_freeze_revalidation.py` (4 tests) covering:
- Successful write followed by `freeze()`, exact replay denial, and `unfreeze()` replay restoration (`Boundary.run`).
- Gateway `AppServices.submit_crossing()` freeze replay denial.
- Policy reload tightening (`DENY` and `ASK`) blocking replay while compatible policy reload preserves cache hit.
- Different principal replay isolation, canonical payload modification raising `IdempotencyConflictError`, TTL expiry, and 6-thread concurrent frozen replay.

---

## 6. Validation Results

All checks below were executed after the final code edit:

1. **Targeted Regression Tests:**
   ```powershell
   .\.venv\Scripts\python.exe -m pytest tests/security/test_idempotency_freeze_revalidation.py -v
   ```
   Result: `4 passed in 1.29s`

2. **Ruff Lint:**
   ```powershell
   .\.venv\Scripts\python.exe -m ruff check core executors gateway sdk cli tests setup.py
   ```
   Result: `All checks passed!`

3. **Strict Mypy:**
   ```powershell
   .\.venv\Scripts\python.exe -m mypy
   ```
   Result: `Success: no issues found in 63 source files`

4. **Full Pytest Suite:**
   ```powershell
   .\.venv\Scripts\python.exe -m pytest -o addopts= -q -rs
   ```
   Result: `670 passed, 14 skipped in 110.50s (0:01:50)` (0 failed; the 14 skipped tests are the optional `httpx` live Ollama test, unprivileged Windows symlink/junction tests, and Linux/macOS/POSIX-only tests).

5. **Package Build & Clean-Environment Smoke Test:**
   - Built wheel via `uv build --offline --clear --out-dir dist-idemp` (`actentra-0.1.0a1-py3-none-any.whl`) and installed into a clean virtual environment.
   - `actentra --version` -> `actentra 0.1.0a1` (exit code `0`)
   - `actentra examples run minimal_file_write` -> `Hash-Chain Check: ok=True, records=2` (exit code `0`)
   - `actentra examples run minimal_blocked_action` -> `Hash-Chain Check: ok=True, records=2` (exit code `0`)

---

## 7. Compatibility Impact & Remaining Limitations

- **Compatibility Impact:** Authorized retries under unchanged or compatible policies continue to return the cached result without re-executing side effects or consuming additional rate-limit quota (`record_rate_limit=False`). Only replays that violate the current freeze state or current policy restrictions are now denied.
- **Remaining Limitations:**
  - Revalidation uses `record_rate_limit=False`, meaning replayed requests are checked against freeze/policy rules without incrementing rate-limit counters.
  - This remediation addresses Stage 2 (idempotency and freeze revalidation) only; other audit findings remain out of scope for this branch.
