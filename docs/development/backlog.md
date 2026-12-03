# Tracked Engineering Backlog

Minor diagnostic and developer-experience items identified during evaluation. These are intentionally tracked separately from security-critical boundary behavior so they can be addressed cleanly without destabilizing core enforcement.

---

## 1. Preserve Diagnostic Details on Approval Callback Exceptions

- **Area:** `sdk/python/actentra/boundary.py` (`approval_callback` handling on `ASK` verdicts)
- **Current behavior:** When a caller-supplied `approval_callback(envelope, decision)` raises an exception, `Boundary` fails closed (blocks execution) and raises `ActionBlockedError`, which is security-safe. However, the underlying exception type/message from the callback is swallowed rather than surfaced in diagnostics or logs.
- **Proposed improvement:** Record or attach a secret-safe diagnostic summary (e.g., callback exception class name) on the resulting `ActionBlockedError` diagnostic / reason without altering fail-closed blocking semantics.

---

## 2. Populate `crossing_id` on All `PostconditionFailedError` Instances

- **Area:** `sdk/python/actentra/boundary.py` (`_execute_internal` and `PostconditionFailedError`)
- **Current behavior:** `PostconditionFailedError` accepts `crossing_id: str | None = None`, but several raise sites in `Boundary._execute_internal` (including when no verifier is configured, when postcondition substitution is rejected, or when postcondition semantics are invalid before an `ObservationRecord` exists) omit `crossing_id`, leaving `exc.crossing_id` as `None`.
- **Proposed improvement:** Pass `crossing_id=envelope.crossing_id` at every `PostconditionFailedError` raise site in `Boundary._execute_internal` so callers and adapters can always correlate failures directly to `boundary.inspect_crossing(exc.crossing_id)`.
