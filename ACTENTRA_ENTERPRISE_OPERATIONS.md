# Actentra Enterprise Operations

**Scope:** Configuration, deployment profiles, secrets & key management, observability, backup/recovery, and reliability procedures.

---

## 1. Configuration & Deployment Profiles

`EnterpriseConfig` (`core/actentra_core/config.py`) and `validate_startup_config()` enforce fail-closed startup checks:

- **`local_dev`:** Lightweight local SDK/testing; no external IdP or SIEM required.
- **`local_gateway`:** Local HTTP daemon with optional isolated broker.
- **`controlled_pilot`:** Requires `require_auth=True`, `allow_unauthenticated_loopback=False`, non-`local_dev` `SecurityProfile`, `KeyRing` + external `CheckpointAnchor`, and TLS when binding outside loopback.
- **`external_production`:** Additionally requires `security_profile='external_production'` and `isolated_broker=True`.
- **Anti-Downgrade:** `validate_startup_config(..., previous_profile=...)` blocks silent downgrades to weaker deployment profiles.

---

## 2. Secrets & Key Management

- **Local & Enterprise Secret Handling (`sdk/python/actentra/secrets.py`):**
  - `SecretsBroker` supports in-memory, env-prefix, Windows DPAPI encrypted files, and optional `SecretProvider` external vault plugins without making external vaults mandatory for local users.
  - `SecretMetadata` enforces `tenant_id`, `allowed_tools`, `expires_at` TTL, and `revoked` flags; `rotate_secret()` increments versions and `revoke_secret()` fails closed.
  - `SecretsBroker.redact()` scrubs known secret values; `SecretsBroker.get_metadata()` exposes non-secret metadata only.
- **Checkpoint Signing Keys (`core/actentra_core/checkpoints.py`, `services.py`):**
  - `KeyRing` manages Ed25519 `KeyRecord`s with `rotate_signing_key()` and `revoke_signing_key()` (`keys:rotate` scope + `admin_audit_events` logging).
  - **Key Loss:** If an active signing key is lost, revoke it in `KeyRing` and rotate to a new Ed25519 keypair; historical checkpoints signed before `revoked_at` remain verifiable via `validate_key_at_time()`.

---

## 3. Operational Observability

- **Metrics (`OperationalMetrics`):** Cardinality-bounded (`max_counters=256`, `max_tenants=128`, `max_latency_ops=64`) with overflow counters (`_cardinality_overflow`, `_tenant_cardinality_overflow`).
- **Tenant Isolation:** `GET /v1/metrics` returns `tenant_counters` scoped to `caller_context.tenant_id` and suppresses `database_path` outside `LOCAL_DEV`.
- **Correlation & Bounded Logging:** `generate_correlation_id()` and `emit_operational_event()` scrub secrets via `sanitize_operational_data()`, truncate oversized strings (`<= 512` chars), and log to `actentra.ops` separately from security receipts.

---

## 4. Reliability, Backup & Recovery

- **Startup Auto-Recovery:** `AppServices.__init__()` automatically invokes `ReceiptStore.recover_system_state()`, expiring stale approvals/leases/claims, transitioning interrupted `executing`/`verification_pending` lifecycles and `in_flight` idempotency keys to `reconciliation_required`, and cleaning `.tmp_*` files.
- **Unknown Outcome Preservation:** Network timeouts and worker crashes record `unknown` / `reconciliation_required` and never auto-convert uncertainty to `success` or blindly retry non-idempotent actions.
- **Backup & Restore:** Back up both the SQLite WAL database (`ReceiptStore.db_path` + `-wal`/`-shm` or via SQLite online backup) and the external `FileCheckpointAnchor` directory together; verify after restore with `verify_log(..., verify_envelopes=True)` and `verify_audit_trail()`.
- **High Availability:** **Single-node production** is the currently supported HA model. Running multiple active-active gateway processes against independent local SQLite files is unsupported.
