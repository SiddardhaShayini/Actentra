# Actentra Identity Architecture (Phase 4)

## 1. Overview & Core Principle

Actentra separates **claimed identity** (untrusted strings in tool arguments, headers, or `agent_id` fields) from **authenticated identity** and **effective execution authority**.

> **An agent may request authority, but it must never be able to manufacture its own authority.**

---

## 2. Principal Model (`core/actentra_core/identity.py`)

`PrincipalType` defines explicit roles across the execution lifecycle:

| Principal Type | Role |
|---|---|
| `local_process` | In-process Mode A caller (`LOCAL_DEV` / local SDK) |
| `human_operator` / `authenticated_operator` | Authenticated administrative or operator principal |
| `human_approver` | Authenticated human approver (`crossings:approve`, optional `provenance:declassify`) |
| `authenticated_agent` | Authenticated AI agent identity |
| `delegated_agent` | Agent acting under a verified `DelegationGrant` |
| `service` / `application` | Authenticated backend service or application principal |
| `broker` | Authoritative Mode B `ExecutionBroker` control plane |
| `worker` / `executor` | Isolated worker or executor principal |
| `unauthenticated_caller` | Unverified caller (fails closed on privileged/enforcing paths) |

`CallerContext` distinguishes:
- **`claimed_identity`**: Untrusted caller-supplied identity string.
- **`authenticated_identity`**: Immutable verified identity (`authenticated_principal_id or principal_id`).
- **`effective_principal_id`**: Always resolves to `authenticated_identity` when authenticated; unverified `claimed_identity` can never override it.
- **`delegated_principal_id` (`delegated_by`)**: Immediate delegating principal.
- **`original_initiating_principal_id`**: Root principal at the origin of a delegation chain.

---

## 3. Authentication & Assurance Model

`AuthAssuranceLevel` records how identity was established:
- `unauthenticated`: No verified credential.
- `local_dev_ephemeral`: `make_local_caller_context()` (`is_local_dev=True`).
- `bearer_static`: Configured static token map (`token_principals`) or shared gateway secret.
- `signed_token`: Cryptographically verified `act1.` principal token (`EdDSA` Ed25519 or `HS256` HMAC-SHA256) via `issue_signed_principal_token()` / `verify_signed_principal_token()`.
- `mtls_certificate`: X.509 client certificate bound via `MTLSPrincipalRegistry` (`extract_certificate_identity()`).
- `os_ipc_peer`: Broker–worker authenticated IPC with ephemeral 256-bit per-worker HMAC-SHA256 keys (`core/actentra_core/ipc.py`).

`CredentialMetadata` binds `auth_method`, `issuer`, `credential_id`, `issued_at`, `expires_at`, `assurance_level`, `session_id`, and `is_local_dev` to `CallerContext`.

---

## 4. Identity Lifecycle & Revocation

`CallerContext.validate_lifecycle(...)` enforces:
1. `authenticated == True`.
2. `CredentialMetadata.is_valid()` (rejects expired `now >= expires_at`, future-dated `issued_at > now + 60s`, and untrusted `issuer`).
3. `allow_local_dev` check (Mode B `ExecutionBroker` rejects `is_local_dev=True` in `CONTROLLED_PILOT` and `EXTERNAL_PRODUCTION`).
4. Session binding (`expected_session_id` check when present).
5. `CredentialRevocationRegistry.is_caller_revoked()` checking revoked `credential_id`, `principal_id`, and `session_id` (with durable SQLite persistence via `ReceiptStore.save_revocation()` / `load_revocations()`).

---

## 5. Local Development vs. Production Guarantees

- **Mode A (In-Process SDK):** `Boundary` enforces `CallerContext` authentication in `CONTROLLED_PILOT` / `EXTERNAL_PRODUCTION` and runs `validate_lifecycle(allow_local_dev=True)`. Because Mode A shares one Python interpreter, it cannot prevent same-process code from constructing in-memory Python objects.
- **Mode B (Isolated Gateway + `ExecutionBroker`):** Transport credentials (`mTLS`, `act1.` signed tokens, static bearer maps) are verified at Gateway ingress (`resolve_http_caller_context()`), re-validated by `ExecutionBroker` (`allow_local_dev=False` in enforcing profiles), bound into `approval_context_hash` (`v2`) and `WorkerExecutionRequest.security_context` under HMAC-SHA256, and verified by `WorkerRuntime` before execution.
- **Consistency Guarantee:** Revocations recorded in `CredentialRevocationRegistry` take effect immediately for all new requests, broker dispatches, and `validate_lifecycle()` checks in the process; multi-node distributed revocation propagation requires shared database/external IdP synchronization (not claimed in single-node SQLite mode).
