# Actentra Phase 4 — Identity, Delegation, Provenance & Information-Flow Security Report

- **Branch:** `security/phase4-identity-provenance` (based on `origin/main` `cd0266e`, where Phase 3 PR #17 is merged)
- **Package Version:** `actentra==0.1.0a1`
- **Host Evaluated:** Windows 11 (AMD64)

---

## 1. Findings Before Implementation (Checkpoint 1 Audit)

1. **Identity & Assurance:** `CallerContext` lacked `CredentialMetadata`, `AuthAssuranceLevel`, revocation tracking, and explicit `SERVICE`/`APPLICATION`/`BROKER`/`WORKER`/`HUMAN_OPERATOR` principal types; `effective_principal_id` could be overridden by `claimed_identity` when `is_agent_allowed()` returned `True`; `make_local_caller_context()` was indistinguishable from production authentication.
2. **Delegation:** `DelegationGrant` only attenuated `scopes` and `allowed_agents` (no `allowed_tools`, `allowed_verbs`, or `allowed_resources`), lacked an explicit `allow_subdelegation` gate, lacked cycle detection in `validate_grant_binding()` and `register_grant()`, and was in-memory only.
3. **Provenance & Information Flow:** Empty `provenance` defaulted `ActionEnvelope.max_taint` and `compute_approval_context_hash()` to `"trusted"`; `ProvenanceItem` lacked `origin_type`, `content_digest`, `verified`, `issuer`, `parent_ids`, and `transformation`; no deterministic transformation, tool-output tagging, or auditable declassification model existed; `Boundary` only propagated `"untrusted"` session taint (ignoring `"unknown"`).
4. **Approval, IPC, & Receipts:** `compute_approval_context_hash()` did not bind `authenticated_principal_id`, `effective_principal_id`, `initiating_principal_id`, `delegating_principal_id`, or `delegation_grant_id`; `WorkerExecutionRequest` did not carry `security_context`; `ReceiptStore` lacked non-secret Phase 4 identity/delegation/provenance columns.

---

## 2. Changes Implemented

- **Identity & Lifecycle ([identity.py](file:///d:/Actentra/core/actentra_core/identity.py), [__init__.py](file:///d:/Actentra/core/actentra_core/__init__.py)):**
  - Extended `PrincipalType`, added `AuthAssuranceLevel` and `CredentialMetadata`, added thread-safe `CredentialRevocationRegistry`, fixed `CallerContext.effective_principal_id`, added `CallerContext.validate_lifecycle()`, tagged `make_local_caller_context()` with `is_local_dev=True`, added Ed25519/HMAC-SHA256 `issue_signed_principal_token()` / `verify_signed_principal_token()`, and wired `act1.` Bearer token verification into `resolve_http_caller_context()`.
- **Delegation & Attenuation ([identity.py](file:///d:/Actentra/core/actentra_core/identity.py)):**
  - Extended `DelegationGrant` (`version=2` signed payload support while preserving `version=1` compatibility) with `allowed_tools`, `allowed_verbs`, `allowed_resources`, `allow_subdelegation`, `original_principal_id`, and `policy_constraints`.
  - Enforced self-delegation rejection, ancestor cycle detection, explicit `allow_subdelegation` checks, action/resource attenuation, and cycle-safe cascading revocation.
- **Provenance & Information Flow ([envelope.py](file:///d:/Actentra/core/actentra_core/envelope.py), [provenance.py](file:///d:/Actentra/core/actentra_core/provenance.py)):**
  - Changed empty/missing provenance `max_taint` from `"trusted"` to `"unknown"`.
  - Added `ProvenanceOriginType`, `compute_content_digest()`, `compute_provenance_digest()`, `build_provenance_item()`, `verify_provenance_item_integrity()`, `validate_provenance_chain()` (max 64 items, max depth 16, acyclic), `sanitize_caller_provenance()`, `join_taint()`, `propagate_transform()`, `tag_tool_output()`, `DeclassificationRecord`, and `declassify_provenance()`.
- **Broker–Worker, Approvals, & Adapters ([adapters.py](file:///d:/Actentra/core/actentra_core/adapters.py), [protocol.py](file:///d:/Actentra/gateway/actentra_gateway/protocol.py), [ipc.py](file:///d:/Actentra/core/actentra_core/ipc.py), [broker.py](file:///d:/Actentra/gateway/actentra_gateway/broker.py), [worker.py](file:///d:/Actentra/gateway/actentra_gateway/worker.py), [boundary.py](file:///d:/Actentra/sdk/python/actentra/boundary.py), [services.py](file:///d:/Actentra/gateway/actentra_gateway/services.py)):**
  - Bound principal and delegation fields into `compute_approval_context_hash()` (`v2` when identity fields are present; `v1` preserved for legacy callers).
  - Preserved full `ProvenanceItem` metadata across adapters, `GatewayProtocol v1`, and Broker–Worker IPC; rejected `agent.id` impersonation in `parse_gateway_request()`.
  - Added `WorkerExecutionRequest.security_context` under HMAC-SHA256 and verified `approval_context_hash`, `max_taint`, and `provenance_digest` in `WorkerRuntime`.
  - Enforced `validate_lifecycle()` (`allow_local_dev=False` in `ExecutionBroker` for `CONTROLLED_PILOT` / `EXTERNAL_PRODUCTION`) and `is_action_allowed_by_delegation()`.
- **Audit, Receipts, & Migrations ([receipts.py](file:///d:/Actentra/core/actentra_core/receipts.py), [receipt.v1.schema.json](file:///d:/Actentra/spec/receipt.v1.schema.json)):**
  - Added 9 nullable Phase 4 evidence columns to `receipts` via safe `ALTER TABLE` migrations, `identity_evidence_classification` (`authenticated`, `caller_claimed_only`, `historical_pre_phase4`), and `delegation_grants` / `revoked_credentials` tables.
  - Preserved pre-Phase 4 historical receipt verification without fabricating Phase 4 evidence.

---

## 3. Validation Results

| Check | Command | Result |
|---|---|---|
| **Full Test Suite** | `.venv\Scripts\python.exe -m pytest` | **543 passed, 11 skipped** in 100.83s (baseline: 521 passed, 9 pre-existing skipped; 23 new Phase 4 tests across 6 files) |
| **Ruff Lint** | `.venv\Scripts\ruff.exe check .` | **All checks passed!** (exit code 0) |
| **Mypy Type Check** | `.venv\Scripts\mypy.exe` | **Success: no issues found in 58 source files** (exit code 0) |
| **Offline Build** | `uv build --offline --out-dir dist-phase4` | **Built `.whl` and `.tar.gz`** (exit code 0) |
| **Isolated Wheel Import** | `uv run --offline --isolated --no-project --with dist-phase4\actentra-0.1.0a1-py3-none-any.whl python -c "..."` | **`PHASE4_WHEEL_OK 0.1.0a1 True True`** (exit code 0) |

### New Phase 4 Test Suites
- [test_phase4_identity_lifecycle.py](file:///d:/Actentra/tests/unit/test_phase4_identity_lifecycle.py) (5 tests)
- [test_phase4_delegation.py](file:///d:/Actentra/tests/unit/test_phase4_delegation.py) (3 tests)
- [test_phase4_provenance.py](file:///d:/Actentra/tests/unit/test_phase4_provenance.py) (5 tests)
- [test_phase4_information_flow.py](file:///d:/Actentra/tests/unit/test_phase4_information_flow.py) (4 tests)
- [test_phase4_integration.py](file:///d:/Actentra/tests/unit/test_phase4_integration.py) (3 tests)
- [test_phase4_receipts_and_migrations.py](file:///d:/Actentra/tests/unit/test_phase4_receipts_and_migrations.py) (3 tests)

---

## 4. Security Claims, Non-Claims, & Remaining Limitations

- **Claims:** Identity is authenticated via mTLS, signed `act1.` tokens, or configured server credentials in Mode B; `effective_principal_id` cannot be overridden by `claimed_identity`; delegation is explicit, bounded, attenuated, cycle-free, and revocable; empty/unknown provenance never defaults to `trusted`; agent summaries and unsupported transformations cannot self-upgrade trust; approvals and Broker–Worker IPC bind principal, delegation, and provenance context.
- **Non-Claims:** Mode A (in-process SDK) cannot isolate against malicious same-process Python code; deterministic provenance/taint tracking does not detect arbitrary semantic prompt injection in natural language; single-node SQLite revocation does not provide instantaneous distributed revocation across multiple independent gateway hosts.
- **Preserved User Work:** `examples/real_agent_demo/actentra_real_agent_demo.ipynb` remained unstaged and unmodified throughout Phase 4.
