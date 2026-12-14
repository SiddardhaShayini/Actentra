"""Tamper-evident, hash-chained SQLite receipt log for Actentra."""

from __future__ import annotations

import contextlib
import dataclasses
import json
import sqlite3
import time
import uuid
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, Any, Literal

if TYPE_CHECKING:
    from actentra_core.checkpoints import (
        AuditTrailVerificationResult,
        CheckpointAnchor,
        KeyRing,
        SignedCheckpoint,
    )
    from actentra_core.warrants import Warrant

from actentra_core.canonicalize import canonicalize_json, hash_canonical
from actentra_core.causal import (
    CausalLink,
    CausalTraceEdge,
    CycleDetectedError,
    detect_cycles,
)
from actentra_core.claims import (
    ExecutionClaim,
    ExecutionClaimError,
    compute_claim_hash,
    generate_claim_id,
)
from actentra_core.coordination import (
    ResourceConflictError,
    ResourceLease,
)
from actentra_core.coordination import (
    utc_iso as utc_lease_iso,
)
from actentra_core.envelope import (
    ActionEnvelope,
    ActionSpec,
    compute_action_hash,
    compute_approval_context_hash,
    utc_now_iso,
)
from actentra_core.evidence import EvidenceRecord, EvidenceTier
from actentra_core.handoffs import TaskHandoffRecord
from actentra_core.lifecycle import (
    ActionLifecycleRecord,
    ActionLifecycleState,
    ActionTransitionRecord,
    DatabaseUnavailableError,
    IdempotencyConflictError,
    IdempotencyInFlightError,
    IdempotencyRecord,
    IdempotencyStatus,
    InvalidStateTransitionError,
    ReconciliationRequiredError,
    validate_lifecycle_transition,
)
from actentra_core.observability import get_global_metrics
from actentra_core.observations import ObservationError, ObservationRecord
from actentra_core.verdict import Decision

GENESIS_HASH = "sha256:" + ("0" * 64)
OutcomeStatus = Literal["success", "failure", "unknown"]
_VALID_OUTCOMES = frozenset({"success", "failure", "unknown"})
EvidenceStatus = Literal[
    "locally_observed", "caller_reported", "externally_verified", "stale", "unknown"
]
_VALID_EVIDENCE_STATUSES = frozenset(
    {"locally_observed", "caller_reported", "externally_verified", "stale", "unknown"}
)


class ReceiptError(RuntimeError):
    """Raised when a durable receipt record cannot be committed or verified."""


@dataclass(frozen=True, slots=True)
class ReceiptRecord:
    seq: int
    record_type: Literal["decision", "outcome"]
    crossing_id: str
    session_id: str
    canonical_hash: str
    policy_version: str
    verdict: str | None
    rule_id: str | None
    reason: str | None
    risk_tags: tuple[str, ...]
    shadow: bool
    status: str | None
    result_hash: str | None
    error: str | None
    ts: str
    prev_hash: str
    entry_hash: str
    evidence_status: str | None = None
    initiating_principal_id: str | None = None
    effective_principal_id: str | None = None
    delegating_principal_id: str | None = None
    delegation_grant_id: str | None = None
    auth_method: str | None = None
    auth_assurance: str | None = None
    provenance_digest: str | None = None
    taint_level: str | None = None
    claimed_identity: str | None = None
    tenant_id: str = "default"

    @property
    def identity_evidence_classification(self) -> str:
        """Classify authenticated, caller-claimed, and pre-Phase 4 historical receipts."""
        phase4_fields = (
            self.initiating_principal_id,
            self.effective_principal_id,
            self.delegating_principal_id,
            self.delegation_grant_id,
            self.auth_method,
            self.auth_assurance,
            self.provenance_digest,
            self.taint_level,
            self.claimed_identity,
        )
        if all(v is None for v in phase4_fields):
            return "historical_pre_phase4"
        if self.auth_method and self.auth_assurance and self.auth_assurance != "unauthenticated":
            return "authenticated"
        return "caller_claimed_only"

    def to_dict(self) -> dict[str, Any]:
        d: dict[str, Any] = {
            "seq": self.seq,
            "record_type": self.record_type,
            "crossing_id": self.crossing_id,
            "session_id": self.session_id,
            "canonical_hash": self.canonical_hash,
            "policy_version": self.policy_version,
            "verdict": self.verdict,
            "rule_id": self.rule_id,
            "reason": self.reason,
            "risk_tags": list(self.risk_tags),
            "shadow": self.shadow,
            "status": self.status,
            "result_hash": self.result_hash,
            "error": self.error,
            "ts": self.ts,
            "prev_hash": self.prev_hash,
            "entry_hash": self.entry_hash,
        }
        if self.evidence_status is not None:
            d["evidence_status"] = self.evidence_status
        for k, v in (
            ("initiating_principal_id", self.initiating_principal_id),
            ("effective_principal_id", self.effective_principal_id),
            ("delegating_principal_id", self.delegating_principal_id),
            ("delegation_grant_id", self.delegation_grant_id),
            ("auth_method", self.auth_method),
            ("auth_assurance", self.auth_assurance),
            ("provenance_digest", self.provenance_digest),
            ("taint_level", self.taint_level),
            ("claimed_identity", self.claimed_identity),
        ):
            if v is not None:
                d[k] = v
        d["identity_evidence_classification"] = self.identity_evidence_classification
        if self.tenant_id != "default":
            d["tenant_id"] = self.tenant_id
        return d


PendingApprovalStatus = Literal[
    "pending", "approved", "rejected", "expired", "consumed", "revoked"
]
_VALID_PENDING_STATUSES = frozenset(
    {"pending", "approved", "rejected", "expired", "consumed", "revoked"}
)


@dataclass(frozen=True, slots=True)
class PendingApprovalRecord:
    crossing_id: str
    session_id: str
    canonical_hash: str
    tool: str
    verb: str
    resource: str
    risk_tags: tuple[str, ...]
    reason: str
    params: dict[str, Any]
    ts: str
    expires_at: float
    status: PendingApprovalStatus
    resolution_ts: str | None = None
    approver_id: str | None = None
    approval_context_hash: str | None = None
    tenant_id: str = "default"
    required_approvals: int = 1
    requester_id: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "crossing_id": self.crossing_id,
            "session_id": self.session_id,
            "canonical_hash": self.canonical_hash,
            "tool": self.tool,
            "verb": self.verb,
            "resource": self.resource,
            "risk_tags": list(self.risk_tags),
            "reason": self.reason,
            "params": self.params,
            "ts": self.ts,
            "expires_at": self.expires_at,
            "expires_in_seconds": max(0.0, round(self.expires_at - time.time(), 1)),
            "status": self.status,
            "resolution_ts": self.resolution_ts,
            "approver_id": self.approver_id,
            "tenant_id": self.tenant_id,
            "required_approvals": self.required_approvals,
            "requester_id": self.requester_id,
        }


@dataclass(frozen=True, slots=True)
class SessionRecord:
    """Server-issued, principal-bound session identity and security context (Phase 2)."""

    session_id: str
    principal_id: str
    trust_domain: str
    policy_version: str
    created_at: float
    expires_at: float
    status: str
    metadata: dict[str, Any]
    tenant_id: str = "default"

    def to_dict(self) -> dict[str, Any]:
        return {
            "session_id": self.session_id,
            "principal_id": self.principal_id,
            "trust_domain": self.trust_domain,
            "policy_version": self.policy_version,
            "created_at": self.created_at,
            "expires_at": self.expires_at,
            "expires_in_seconds": max(0.0, round(self.expires_at - time.time(), 1)),
            "status": self.status,
            "metadata": dict(self.metadata),
            "tenant_id": self.tenant_id,
        }


@dataclass(frozen=True, slots=True)
class VerificationResult:
    ok: bool
    total_records: int
    last_hash: str
    errors: tuple[str, ...] = ()


def _compute_entry_hash(
    *,
    seq: int,
    record_type: str,
    crossing_id: str,
    session_id: str,
    canonical_hash: str,
    policy_version: str,
    verdict: str | None,
    rule_id: str | None,
    reason: str | None,
    risk_tags: list[str] | tuple[str, ...],
    shadow: bool,
    status: str | None,
    result_hash: str | None,
    error: str | None,
    ts: str,
    prev_hash: str,
    evidence_status: str | None = None,
    initiating_principal_id: str | None = None,
    effective_principal_id: str | None = None,
    delegating_principal_id: str | None = None,
    delegation_grant_id: str | None = None,
    auth_method: str | None = None,
    auth_assurance: str | None = None,
    provenance_digest: str | None = None,
    taint_level: str | None = None,
    claimed_identity: str | None = None,
    tenant_id: str | None = None,
) -> str:
    payload: dict[str, Any] = {
        "seq": seq,
        "record_type": record_type,
        "crossing_id": crossing_id,
        "session_id": session_id,
        "canonical_hash": canonical_hash,
        "policy_version": policy_version,
        "verdict": verdict,
        "rule_id": rule_id,
        "reason": reason,
        "risk_tags": list(risk_tags),
        "shadow": shadow,
        "status": status,
        "result_hash": result_hash,
        "error": error,
        "ts": ts,
        "prev_hash": prev_hash,
    }
    if evidence_status is not None:
        payload["evidence_status"] = evidence_status
    for k, v in (
        ("initiating_principal_id", initiating_principal_id),
        ("effective_principal_id", effective_principal_id),
        ("delegating_principal_id", delegating_principal_id),
        ("delegation_grant_id", delegation_grant_id),
        ("auth_method", auth_method),
        ("auth_assurance", auth_assurance),
        ("provenance_digest", provenance_digest),
        ("taint_level", taint_level),
        ("claimed_identity", claimed_identity),
    ):
        if v is not None:
            payload[k] = v
    if tenant_id is not None and tenant_id != "default":
        payload["tenant_id"] = tenant_id
    return hash_canonical(payload)


def _row_to_receipt_record(row: tuple[Any, ...]) -> ReceiptRecord:
    risk_list = json.loads(str(row[9]))
    rec_type: Literal["decision", "outcome"] = "decision" if row[1] == "decision" else "outcome"
    evidence_status = str(row[17]) if len(row) > 17 and row[17] is not None else None

    def _opt_str(idx: int) -> str | None:
        return str(row[idx]) if len(row) > idx and row[idx] is not None else None

    return ReceiptRecord(
        seq=int(row[0]),
        record_type=rec_type,
        crossing_id=str(row[2]),
        session_id=str(row[3]),
        canonical_hash=str(row[4]),
        policy_version=str(row[5]),
        verdict=str(row[6]) if row[6] is not None else None,
        rule_id=str(row[7]) if row[7] is not None else None,
        reason=str(row[8]) if row[8] is not None else None,
        risk_tags=tuple(str(t) for t in risk_list),
        shadow=bool(row[10]),
        status=str(row[11]) if row[11] is not None else None,
        result_hash=str(row[12]) if row[12] is not None else None,
        error=str(row[13]) if row[13] is not None else None,
        ts=str(row[14]),
        prev_hash=str(row[15]),
        entry_hash=str(row[16]),
        evidence_status=evidence_status,
        initiating_principal_id=_opt_str(18),
        effective_principal_id=_opt_str(19),
        delegating_principal_id=_opt_str(20),
        delegation_grant_id=_opt_str(21),
        auth_method=_opt_str(22),
        auth_assurance=_opt_str(23),
        provenance_digest=_opt_str(24),
        taint_level=_opt_str(25),
        claimed_identity=_opt_str(26),
        tenant_id=_opt_str(27) or "default",
    )


_RECEIPT_SELECT_COLS = (
    "seq, record_type, crossing_id, session_id, canonical_hash, "
    "policy_version, verdict, rule_id, reason, risk_tags_json, "
    "shadow, status, result_hash, error, ts, prev_hash, entry_hash, "
    "evidence_status, initiating_principal_id, effective_principal_id, "
    "delegating_principal_id, delegation_grant_id, auth_method, auth_assurance, "
    "provenance_digest, taint_level, claimed_identity, tenant_id"
)


class ReceiptStore:
    """Append-only SQLite WAL receipt store with SHA-256 hash chaining."""

    def __init__(self, db_path: str | Path, *, synchronous: str = "NORMAL") -> None:
        self._db_path = Path(db_path)
        self._db_path.parent.mkdir(parents=True, exist_ok=True)
        self._synchronous = synchronous if synchronous in ("FULL", "NORMAL", "EXTRA") else "NORMAL"
        self._init_db()

    @property
    def db_path(self) -> Path:
        return self._db_path

    def _connect(self) -> sqlite3.Connection:
        try:
            conn = sqlite3.connect(self._db_path, timeout=15.0, isolation_level=None)
            conn.execute("PRAGMA journal_mode=WAL;")
            conn.execute(f"PRAGMA synchronous={self._synchronous};")
            conn.execute("PRAGMA foreign_keys=ON;")
            conn.execute("PRAGMA busy_timeout=15000;")
            return conn
        except (sqlite3.DatabaseError, sqlite3.OperationalError) as exc:
            err_msg = str(exc).lower()
            if any(
                term in err_msg
                for term in ("malformed", "not a database", "corrupt", "disk i/o error")
            ):
                raise DatabaseUnavailableError(
                    f"Persistent database is corrupted or unavailable: {exc}"
                ) from exc
            raise

    def _init_db(self) -> None:
        conn = self._connect()
        try:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS receipts (
                    seq INTEGER PRIMARY KEY AUTOINCREMENT,
                    record_type TEXT NOT NULL CHECK (record_type IN ('decision', 'outcome')),
                    crossing_id TEXT NOT NULL,
                    session_id TEXT NOT NULL,
                    canonical_hash TEXT NOT NULL,
                    policy_version TEXT NOT NULL,
                    verdict TEXT,
                    rule_id TEXT,
                    reason TEXT,
                    risk_tags_json TEXT NOT NULL,
                    shadow INTEGER NOT NULL DEFAULT 0,
                    status TEXT CHECK (
                        status IN ('success', 'failure', 'unknown') OR status IS NULL
                    ),
                    result_hash TEXT,
                    error TEXT,
                    ts TEXT NOT NULL,
                    prev_hash TEXT NOT NULL,
                    entry_hash TEXT NOT NULL,
                    evidence_status TEXT CHECK (
                        evidence_status IN (
                            'locally_observed', 'caller_reported', 'externally_verified',
                            'stale', 'unknown'
                        ) OR evidence_status IS NULL
                    ),
                    initiating_principal_id TEXT,
                    effective_principal_id TEXT,
                    delegating_principal_id TEXT,
                    delegation_grant_id TEXT,
                    auth_method TEXT,
                    auth_assurance TEXT,
                    provenance_digest TEXT,
                    taint_level TEXT,
                    claimed_identity TEXT
                );
                """
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_receipts_crossing ON receipts(crossing_id);"
            )
            conn.execute(
                """
                CREATE UNIQUE INDEX IF NOT EXISTS idx_receipts_unique_outcome
                ON receipts(crossing_id)
                WHERE record_type = 'outcome';
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS action_envelopes (
                    crossing_id TEXT PRIMARY KEY,
                    envelope_json TEXT NOT NULL
                );
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS pending_approvals (
                    crossing_id TEXT PRIMARY KEY,
                    session_id TEXT NOT NULL,
                    canonical_hash TEXT NOT NULL,
                    tool TEXT NOT NULL,
                    verb TEXT NOT NULL,
                    resource TEXT NOT NULL,
                    risk_tags_json TEXT NOT NULL,
                    reason TEXT NOT NULL,
                    params_json TEXT NOT NULL,
                    ts TEXT NOT NULL,
                    expires_at REAL NOT NULL,
                    status TEXT NOT NULL CHECK (
                        status IN (
                            'pending', 'approved', 'rejected', 'expired', 'consumed', 'revoked'
                        )
                    ),
                    resolution_ts TEXT,
                    approver_id TEXT,
                    approval_context_hash TEXT,
                    required_approvals INTEGER NOT NULL DEFAULT 1,
                    requester_id TEXT
                );
                """
            )
            with contextlib.suppress(sqlite3.OperationalError):
                conn.execute("ALTER TABLE pending_approvals ADD COLUMN approver_id TEXT;")
            with contextlib.suppress(sqlite3.OperationalError):
                conn.execute("ALTER TABLE pending_approvals ADD COLUMN approval_context_hash TEXT;")
            with contextlib.suppress(sqlite3.OperationalError):
                conn.execute(
                    "ALTER TABLE pending_approvals "
                    "ADD COLUMN required_approvals INTEGER NOT NULL DEFAULT 1;"
                )
            with contextlib.suppress(sqlite3.OperationalError):
                conn.execute("ALTER TABLE pending_approvals ADD COLUMN requester_id TEXT;")
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_pending_status ON pending_approvals(status);"
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_pending_expires ON pending_approvals(expires_at);"
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS observations (
                    observation_id TEXT PRIMARY KEY,
                    crossing_id TEXT,
                    subject_resource TEXT NOT NULL,
                    claim TEXT NOT NULL,
                    status TEXT NOT NULL CHECK (
                        status IN ('verified', 'refuted', 'unknown', 'error', 'stale')
                    ),
                    observed_digest TEXT,
                    observed_at TEXT NOT NULL,
                    expires_at TEXT,
                    verifier_id TEXT NOT NULL,
                    verifier_version TEXT NOT NULL,
                    trust_domain TEXT NOT NULL,
                    metadata_json TEXT NOT NULL,
                    error TEXT,
                    observation_hash TEXT NOT NULL,
                    verification_id TEXT,
                    claim_id TEXT,
                    canonical_action_hash TEXT,
                    expected_postcondition TEXT,
                    expected_digest TEXT,
                    executor_principal_id TEXT,
                    verifier_principal_id TEXT,
                    policy_version TEXT,
                    verification_context_hash TEXT,
                    consumed_at TEXT,
                    consumed_by_crossing_id TEXT,
                    consumed_by_claim_id TEXT
                );
                """
            )
            for col, col_type in (
                ("verification_id", "TEXT"),
                ("claim_id", "TEXT"),
                ("canonical_action_hash", "TEXT"),
                ("expected_postcondition", "TEXT"),
                ("expected_digest", "TEXT"),
                ("executor_principal_id", "TEXT"),
                ("verifier_principal_id", "TEXT"),
                ("policy_version", "TEXT"),
                ("verification_context_hash", "TEXT"),
                ("consumed_at", "TEXT"),
                ("consumed_by_crossing_id", "TEXT"),
                ("consumed_by_claim_id", "TEXT"),
            ):
                with contextlib.suppress(sqlite3.Error):
                    conn.execute(f"ALTER TABLE observations ADD COLUMN {col} {col_type};")
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_obs_crossing ON observations(crossing_id);"
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_obs_claim ON observations(claim_id);"
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_obs_resource ON observations(subject_resource);"
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_obs_observed_at ON observations(observed_at);"
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS causal_links (
                    link_id TEXT PRIMARY KEY,
                    link_version TEXT NOT NULL,
                    source_id TEXT NOT NULL,
                    source_type TEXT NOT NULL,
                    relation TEXT NOT NULL,
                    target_id TEXT NOT NULL,
                    target_type TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    metadata_json TEXT NOT NULL
                );
                """
            )
            conn.execute(
                """
                CREATE INDEX IF NOT EXISTS idx_causal_links_source
                ON causal_links(source_type, source_id);
                """
            )
            conn.execute(
                """
                CREATE INDEX IF NOT EXISTS idx_causal_links_target
                ON causal_links(target_type, target_id);
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS task_handoffs (
                    handoff_id TEXT PRIMARY KEY,
                    handoff_version TEXT NOT NULL DEFAULT '1',
                    task_id TEXT NOT NULL,
                    status TEXT NOT NULL CHECK (
                        status IN ('active', 'completed', 'revoked', 'expired', 'contradicted')
                    ),
                    current_step INTEGER NOT NULL DEFAULT 1,
                    initiator_agent_id TEXT NOT NULL,
                    assigned_agent_id TEXT NOT NULL,
                    verifier_agent_id TEXT NOT NULL,
                    allowed_verbs_json TEXT NOT NULL DEFAULT '[]',
                    allowed_resources_json TEXT NOT NULL DEFAULT '[]',
                    prior_crossings_json TEXT NOT NULL DEFAULT '[]',
                    prior_observations_json TEXT NOT NULL DEFAULT '[]',
                    assertions_json TEXT NOT NULL DEFAULT '{}',
                    contradictions_json TEXT NOT NULL DEFAULT '[]',
                    created_at TEXT NOT NULL,
                    expires_at TEXT,
                    handoff_hash TEXT NOT NULL
                );
                """
            )
            conn.execute("CREATE INDEX IF NOT EXISTS idx_handoff_task ON task_handoffs(task_id);")
            conn.execute(
                """
                CREATE INDEX IF NOT EXISTS idx_handoff_assigned
                ON task_handoffs(assigned_agent_id);
                """
            )
            conn.execute("CREATE INDEX IF NOT EXISTS idx_handoff_status ON task_handoffs(status);")

            # Migration for evidence_status on existing receipts tables
            with contextlib.suppress(sqlite3.OperationalError):
                conn.execute(
                    "ALTER TABLE receipts ADD COLUMN evidence_status TEXT CHECK ("
                    "evidence_status IN ("
                    "'locally_observed', 'caller_reported', 'externally_verified', "
                    "'stale', 'unknown') OR evidence_status IS NULL"
                    ");"
                )

            # Phase 4: Safe migrations for identity, delegation, and provenance evidence
            for col_name in (
                "initiating_principal_id",
                "effective_principal_id",
                "delegating_principal_id",
                "delegation_grant_id",
                "auth_method",
                "auth_assurance",
                "provenance_digest",
                "taint_level",
                "claimed_identity",
            ):
                with contextlib.suppress(sqlite3.OperationalError):
                    conn.execute(f"ALTER TABLE receipts ADD COLUMN {col_name} TEXT;")

            # Phase 4: Durable delegation grants & credential revocations
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS delegation_grants (
                    grant_id TEXT PRIMARY KEY,
                    delegator_id TEXT NOT NULL,
                    delegatee_id TEXT NOT NULL,
                    parent_grant_id TEXT,
                    revoked INTEGER NOT NULL DEFAULT 0,
                    expires_at REAL,
                    grant_json TEXT NOT NULL
                );
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS revoked_credentials (
                    revocation_key TEXT PRIMARY KEY,
                    kind TEXT NOT NULL,
                    target_id TEXT NOT NULL,
                    reason TEXT,
                    revoked_by TEXT,
                    revoked_at REAL NOT NULL
                );
                """
            )

            # Phase 5: Typed evidence records table
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS evidence_records (
                    evidence_id TEXT PRIMARY KEY,
                    crossing_id TEXT NOT NULL,
                    tier TEXT NOT NULL CHECK (
                        tier IN (
                            'locally_observed', 'caller_reported', 'externally_verified',
                            'stale', 'unknown'
                        )
                    ),
                    trust_domain TEXT NOT NULL,
                    collector TEXT NOT NULL,
                    observed_at TEXT NOT NULL,
                    expires_at TEXT,
                    details_json TEXT NOT NULL,
                    evidence_hash TEXT NOT NULL
                );
                """
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_evidence_crossing ON evidence_records(crossing_id);"
            )
            conn.execute("CREATE INDEX IF NOT EXISTS idx_evidence_tier ON evidence_records(tier);")
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_evidence_observed ON evidence_records(observed_at);"
            )

            # Phase 5: Persistent session cumulative budgets across restarts
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS session_budgets (
                    session_id TEXT PRIMARY KEY,
                    actions_count INTEGER NOT NULL DEFAULT 0,
                    external_calls_count INTEGER NOT NULL DEFAULT 0,
                    write_bytes_count INTEGER NOT NULL DEFAULT 0,
                    updated_at TEXT NOT NULL
                );
                """
            )

            # Phase 5: Persistent session taints across restarts
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS session_taints (
                    session_id TEXT PRIMARY KEY,
                    taint_level TEXT NOT NULL CHECK (
                        taint_level IN ('trusted', 'untrusted', 'unknown')
                    ),
                    updated_at TEXT NOT NULL
                );
                """
            )

            # Phase 2 Hardening: Server-controlled session identity and ownership
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS sessions (
                    session_id TEXT PRIMARY KEY,
                    principal_id TEXT NOT NULL,
                    trust_domain TEXT NOT NULL,
                    policy_version TEXT NOT NULL,
                    created_at REAL NOT NULL,
                    expires_at REAL NOT NULL,
                    status TEXT NOT NULL CHECK (status IN ('active', 'expired', 'revoked')),
                    metadata_json TEXT NOT NULL DEFAULT '{}'
                );
                """
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_sessions_principal ON sessions(principal_id);"
            )
            conn.execute("CREATE INDEX IF NOT EXISTS idx_sessions_status ON sessions(status);")

            # Phase 2 Hardening: Persistent principal cumulative budgets
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS principal_budgets (
                    principal_id TEXT PRIMARY KEY,
                    actions_count INTEGER NOT NULL DEFAULT 0,
                    external_calls_count INTEGER NOT NULL DEFAULT 0,
                    write_bytes_count INTEGER NOT NULL DEFAULT 0,
                    updated_at TEXT NOT NULL
                );
                """
            )

            # Phase 2 Hardening: Persistent principal taints
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS principal_taints (
                    principal_id TEXT PRIMARY KEY,
                    taint_level TEXT NOT NULL CHECK (
                        taint_level IN ('trusted', 'untrusted', 'unknown')
                    ),
                    updated_at TEXT NOT NULL
                );
                """
            )

            # Phase 6: Durable resource leases for multi-agent coordination
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS resource_leases (
                    lease_id TEXT PRIMARY KEY,
                    lease_version TEXT NOT NULL,
                    resource TEXT NOT NULL,
                    owner_agent_id TEXT NOT NULL,
                    session_id TEXT NOT NULL,
                    mode TEXT NOT NULL CHECK (mode IN ('exclusive', 'shared')),
                    status TEXT NOT NULL CHECK (status IN ('active', 'released', 'expired')),
                    acquired_at TEXT NOT NULL,
                    expires_at TEXT NOT NULL,
                    metadata_json TEXT NOT NULL,
                    lease_hash TEXT NOT NULL
                );
                """
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_lease_resource ON resource_leases(resource);"
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_lease_owner ON resource_leases("
                "owner_agent_id, status);"
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_lease_status_exp ON resource_leases("
                "status, expires_at);"
            )

            # Phase 6: Durable warrant usage and quota counters across restarts (Finding 3)
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS warrant_usages (
                    warrant_id TEXT PRIMARY KEY,
                    issuer TEXT NOT NULL,
                    holder TEXT NOT NULL,
                    max_uses INTEGER,
                    consumed_uses INTEGER NOT NULL DEFAULT 0,
                    expires_at TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );
                """
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_warrant_usages_holder ON warrant_usages(holder);"
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_warrant_usages_expires "
                "ON warrant_usages(expires_at);"
            )

            # Phase 7: Durable one-time execution claims for outcome binding (Finding 5)
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS execution_claims (
                    claim_id TEXT PRIMARY KEY,
                    crossing_id TEXT NOT NULL,
                    executor_principal_id TEXT NOT NULL,
                    session_id TEXT NOT NULL,
                    canonical_hash TEXT NOT NULL,
                    status TEXT NOT NULL CHECK (status IN ('issued', 'consumed', 'expired')),
                    issued_at TEXT NOT NULL,
                    expires_at REAL NOT NULL,
                    consumed_at TEXT,
                    approval_or_warrant_id TEXT,
                    result_digest TEXT,
                    evidence_id TEXT,
                    verification_status TEXT DEFAULT 'unverified',
                    context_hash TEXT,
                    claim_hash TEXT NOT NULL
                );
                """
            )
            # Add columns if migrating existing database
            for col, col_type in (
                ("approval_or_warrant_id", "TEXT"),
                ("result_digest", "TEXT"),
                ("evidence_id", "TEXT"),
                ("verification_status", "TEXT DEFAULT 'unverified'"),
                ("context_hash", "TEXT"),
            ):
                with contextlib.suppress(sqlite3.Error):
                    conn.execute(f"ALTER TABLE execution_claims ADD COLUMN {col} {col_type};")

            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_claim_crossing ON execution_claims(crossing_id);"
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_claim_executor ON execution_claims("
                "executor_principal_id, status);"
            )

            # Phase 5: Durable outcome reconciliations for uncertain outcomes (ACT-06)
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS outcome_reconciliations (
                    reconciliation_id TEXT PRIMARY KEY,
                    crossing_id TEXT NOT NULL,
                    original_status TEXT NOT NULL,
                    reconciled_status TEXT NOT NULL CHECK (
                        reconciled_status IN ('success', 'failure', 'unknown')
                    ),
                    evidence_status TEXT NOT NULL,
                    reason TEXT,
                    observation_id TEXT,
                    reconciled_at TEXT NOT NULL,
                    reconciler_id TEXT NOT NULL
                );
                """
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_reconciliations_crossing "
                "ON outcome_reconciliations(crossing_id);"
            )

            # Phase 7: Action lifecycle state machine table (Invariant I16)
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS action_lifecycle (
                    crossing_id TEXT PRIMARY KEY,
                    current_state TEXT NOT NULL CHECK (
                        current_state IN (
                            'created', 'authorized', 'approved', 'claimed', 'executing',
                            'verification_pending', 'succeeded', 'failed', 'unknown',
                            'reconciliation_required'
                        )
                    ),
                    session_id TEXT NOT NULL,
                    principal_id TEXT NOT NULL,
                    canonical_hash TEXT NOT NULL,
                    idempotency_key TEXT,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    details_json TEXT NOT NULL DEFAULT '{}'
                );
                """
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_lifecycle_state ON action_lifecycle(current_state);"
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_lifecycle_session "
                "ON action_lifecycle(session_id);"
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_lifecycle_principal "
                "ON action_lifecycle(principal_id);"
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_lifecycle_idempotency "
                "ON action_lifecycle(idempotency_key);"
            )

            # Phase 7: Immutable audit log of action state transitions
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS action_transitions (
                    transition_id TEXT PRIMARY KEY,
                    crossing_id TEXT NOT NULL,
                    from_state TEXT NOT NULL,
                    to_state TEXT NOT NULL,
                    transitioned_at TEXT NOT NULL,
                    actor_id TEXT NOT NULL,
                    reason TEXT
                );
                """
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_transitions_crossing "
                "ON action_transitions(crossing_id);"
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_transitions_time "
                "ON action_transitions(transitioned_at);"
            )

            # Phase 7: Durable idempotency records preventing replay side-effects
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS idempotency_records (
                    idempotency_key TEXT NOT NULL,
                    principal_id TEXT NOT NULL,
                    canonical_hash TEXT NOT NULL,
                    tool TEXT NOT NULL,
                    verb TEXT NOT NULL,
                    crossing_id TEXT NOT NULL,
                    status TEXT NOT NULL CHECK (
                        status IN ('in_flight', 'completed', 'failed', 'reconciliation_required')
                    ),
                    result_hash TEXT,
                    response_json TEXT,
                    created_at TEXT NOT NULL,
                    expires_at REAL NOT NULL,
                    PRIMARY KEY (principal_id, idempotency_key)
                );
                """
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_idempotency_crossing "
                "ON idempotency_records(crossing_id);"
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_idempotency_status "
                "ON idempotency_records(status);"
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_idempotency_expires "
                "ON idempotency_records(expires_at);"
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS tenants (
                    tenant_id TEXT PRIMARY KEY,
                    display_name TEXT NOT NULL,
                    org_id TEXT,
                    status TEXT NOT NULL DEFAULT 'active'
                        CHECK (status IN ('active', 'suspended', 'retired')),
                    created_at TEXT NOT NULL,
                    created_by TEXT NOT NULL,
                    metadata_json TEXT NOT NULL DEFAULT '{}'
                );
                """
            )
            conn.execute(
                """
                INSERT OR IGNORE INTO tenants (
                    tenant_id, display_name, org_id, status, created_at, created_by
                ) VALUES ('default', 'Default Tenant', NULL, 'active', ?, 'system:init');
                """,
                (utc_now_iso(),),
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS role_assignments (
                    assignment_id TEXT PRIMARY KEY,
                    principal_id TEXT NOT NULL,
                    role TEXT NOT NULL,
                    tenant_id TEXT NOT NULL DEFAULT 'default',
                    granted_by TEXT NOT NULL,
                    granted_at TEXT NOT NULL,
                    expires_at REAL,
                    revoked INTEGER NOT NULL DEFAULT 0,
                    revoked_at TEXT,
                    revoked_by TEXT,
                    reason TEXT
                );
                """
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_role_assignments_principal "
                "ON role_assignments(principal_id, tenant_id, revoked);"
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS admin_audit_events (
                    event_id TEXT PRIMARY KEY,
                    ts TEXT NOT NULL,
                    tenant_id TEXT NOT NULL DEFAULT 'default',
                    actor_principal_id TEXT NOT NULL,
                    actor_principal_type TEXT NOT NULL,
                    action TEXT NOT NULL,
                    target_type TEXT NOT NULL,
                    target_id TEXT NOT NULL,
                    outcome TEXT NOT NULL,
                    details_json TEXT NOT NULL DEFAULT '{}'
                );
                """
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_admin_audit_tenant_ts "
                "ON admin_audit_events(tenant_id, ts);"
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS approval_decisions (
                    decision_id TEXT PRIMARY KEY,
                    crossing_id TEXT NOT NULL,
                    tenant_id TEXT NOT NULL DEFAULT 'default',
                    approver_id TEXT NOT NULL,
                    decision TEXT NOT NULL CHECK (decision IN ('approve', 'reject', 'revoke')),
                    reason TEXT,
                    approval_context_hash TEXT,
                    ts TEXT NOT NULL
                );
                """
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_approval_decisions_crossing "
                "ON approval_decisions(crossing_id, tenant_id);"
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS policy_versions (
                    version_id TEXT PRIMARY KEY,
                    policy_id TEXT NOT NULL,
                    version_num INTEGER NOT NULL,
                    tenant_id TEXT NOT NULL DEFAULT 'default',
                    scope_level TEXT NOT NULL DEFAULT 'tenant',
                    scope_target TEXT NOT NULL DEFAULT '*',
                    yaml_text TEXT NOT NULL,
                    content_sha256 TEXT NOT NULL,
                    status TEXT NOT NULL CHECK (
                        status IN (
                            'draft', 'validated', 'pending_approval', 'approved',
                            'active', 'retired', 'rolled_back', 'unsafe'
                        )
                    ),
                    created_by TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    approved_by TEXT,
                    approved_at TEXT,
                    activated_by TEXT,
                    activated_at TEXT,
                    retired_at TEXT,
                    reason TEXT
                );
                """
            )
            conn.execute(
                "CREATE UNIQUE INDEX IF NOT EXISTS idx_policy_versions_unique "
                "ON policy_versions(tenant_id, policy_id, version_num);"
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_policy_versions_active "
                "ON policy_versions(tenant_id, scope_level, scope_target, status);"
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS retention_policies (
                    tenant_id TEXT PRIMARY KEY,
                    min_retention_days INTEGER NOT NULL DEFAULT 90,
                    legal_hold INTEGER NOT NULL DEFAULT 0,
                    updated_by TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );
                """
            )
            for tbl in (
                "receipts",
                "pending_approvals",
                "action_lifecycle",
                "sessions",
                "delegation_grants",
                "resource_leases",
                "task_handoffs",
                "observations",
                "evidence_records",
                "causal_links",
                "execution_claims",
                "idempotency_records",
            ):
                t_cols = {row[1] for row in conn.execute(f"PRAGMA table_info({tbl});").fetchall()}
                if "tenant_id" not in t_cols:
                    conn.execute(
                        f"ALTER TABLE {tbl} ADD COLUMN tenant_id TEXT NOT NULL DEFAULT 'default';"
                    )
                conn.execute(
                    f"CREATE INDEX IF NOT EXISTS idx_{tbl}_tenant ON {tbl}(tenant_id);"
                )
        except sqlite3.Error as exc:
            raise ReceiptError(f"Failed to initialize receipt store: {exc}") from exc
        finally:
            conn.close()

    def _append_record(
        self,
        *,
        record_type: Literal["decision", "outcome"],
        crossing_id: str,
        session_id: str,
        canonical_hash: str,
        policy_version: str,
        verdict: str | None,
        rule_id: str | None,
        reason: str | None,
        risk_tags: tuple[str, ...],
        shadow: bool,
        status: OutcomeStatus | None,
        result_hash: str | None,
        error: str | None,
        evidence_status: str | None = None,
        ts: str | None = None,
        envelope: ActionEnvelope | None = None,
        observation: ObservationRecord | None = None,
        initiating_principal_id: str | None = None,
        effective_principal_id: str | None = None,
        delegating_principal_id: str | None = None,
        delegation_grant_id: str | None = None,
        auth_method: str | None = None,
        auth_assurance: str | None = None,
        provenance_digest: str | None = None,
        taint_level: str | None = None,
        claimed_identity: str | None = None,
        tenant_id: str = "default",
    ) -> ReceiptRecord:
        stamp = ts or utc_now_iso()
        eff_tenant = tenant_id.strip() if tenant_id and tenant_id.strip() else "default"
        risk_json = canonicalize_json(list(risk_tags))
        conn = self._connect()
        try:
            conn.execute("BEGIN IMMEDIATE;")
            if record_type == "outcome":
                existing = conn.execute(
                    "SELECT seq FROM receipts "
                    "WHERE crossing_id = ? AND record_type = 'outcome' LIMIT 1;",
                    (crossing_id,),
                ).fetchone()
                if existing is not None:
                    raise ReceiptError(f"Outcome already recorded for crossing '{crossing_id}'")

            row = conn.execute(
                "SELECT seq, entry_hash FROM receipts ORDER BY seq DESC LIMIT 1;"
            ).fetchone()
            if row is None:
                next_seq = 1
                prev_hash = GENESIS_HASH
            else:
                next_seq = int(row[0]) + 1
                prev_hash = str(row[1])

            entry_hash = _compute_entry_hash(
                seq=next_seq,
                record_type=record_type,
                crossing_id=crossing_id,
                session_id=session_id,
                canonical_hash=canonical_hash,
                policy_version=policy_version,
                verdict=verdict,
                rule_id=rule_id,
                reason=reason,
                risk_tags=risk_tags,
                shadow=shadow,
                status=status,
                result_hash=result_hash,
                error=error,
                ts=stamp,
                prev_hash=prev_hash,
                evidence_status=evidence_status,
                initiating_principal_id=initiating_principal_id,
                effective_principal_id=effective_principal_id,
                delegating_principal_id=delegating_principal_id,
                delegation_grant_id=delegation_grant_id,
                auth_method=auth_method,
                auth_assurance=auth_assurance,
                provenance_digest=provenance_digest,
                taint_level=taint_level,
                claimed_identity=claimed_identity,
                tenant_id=eff_tenant,
            )

            conn.execute(
                """
                INSERT INTO receipts (
                    seq, record_type, crossing_id, session_id, canonical_hash,
                    policy_version, verdict, rule_id, reason, risk_tags_json,
                    shadow, status, result_hash, error, ts, prev_hash, entry_hash,
                    evidence_status, initiating_principal_id, effective_principal_id,
                    delegating_principal_id, delegation_grant_id, auth_method, auth_assurance,
                    provenance_digest, taint_level, claimed_identity, tenant_id
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?,
                          ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);
                """,
                (
                    next_seq,
                    record_type,
                    crossing_id,
                    session_id,
                    canonical_hash,
                    policy_version,
                    verdict,
                    rule_id,
                    reason,
                    risk_json,
                    1 if shadow else 0,
                    status,
                    result_hash,
                    error,
                    stamp,
                    prev_hash,
                    entry_hash,
                    evidence_status,
                    initiating_principal_id,
                    effective_principal_id,
                    delegating_principal_id,
                    delegation_grant_id,
                    auth_method,
                    auth_assurance,
                    provenance_digest,
                    taint_level,
                    claimed_identity,
                    eff_tenant,
                ),
            )
            if envelope is not None:
                conn.execute(
                    """
                    INSERT OR REPLACE INTO action_envelopes (
                        crossing_id, envelope_json
                    ) VALUES (?, ?);
                    """,
                    (envelope.crossing_id, canonicalize_json(envelope.to_dict())),
                )
            if observation is not None:
                conn.execute(
                    """
                    INSERT OR IGNORE INTO observations (
                        observation_id, crossing_id, subject_resource, claim, status,
                        observed_digest, observed_at, expires_at, verifier_id,
                        verifier_version, trust_domain, metadata_json, error, observation_hash,
                        verification_id, claim_id, canonical_action_hash,
                        expected_postcondition, expected_digest, executor_principal_id,
                        verifier_principal_id, policy_version, verification_context_hash,
                        consumed_at, consumed_by_crossing_id, consumed_by_claim_id
                    ) VALUES (
                        ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?,
                        ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?
                    );
                    """,
                    self._obs_insert_params(observation),
                )
            conn.execute("COMMIT;")
        except sqlite3.Error as exc:
            with contextlib.suppress(sqlite3.Error):
                conn.execute("ROLLBACK;")
            if "UNIQUE constraint failed" in str(exc) and record_type == "outcome":
                raise ReceiptError(
                    f"Outcome already recorded for crossing '{crossing_id}'"
                ) from exc
            raise ReceiptError(f"Failed to commit receipt record: {exc}") from exc
        except Exception:
            with contextlib.suppress(sqlite3.Error):
                conn.execute("ROLLBACK;")
            raise
        finally:
            conn.close()

        return ReceiptRecord(
            seq=next_seq,
            record_type=record_type,
            crossing_id=crossing_id,
            session_id=session_id,
            canonical_hash=canonical_hash,
            policy_version=policy_version,
            verdict=verdict,
            rule_id=rule_id,
            reason=reason,
            risk_tags=risk_tags,
            shadow=shadow,
            status=status,
            result_hash=result_hash,
            error=error,
            ts=stamp,
            prev_hash=prev_hash,
            entry_hash=entry_hash,
            evidence_status=evidence_status,
            initiating_principal_id=initiating_principal_id,
            effective_principal_id=effective_principal_id,
            delegating_principal_id=delegating_principal_id,
            delegation_grant_id=delegation_grant_id,
            auth_method=auth_method,
            auth_assurance=auth_assurance,
            provenance_digest=provenance_digest,
            taint_level=taint_level,
            claimed_identity=claimed_identity,
            tenant_id=eff_tenant,
        )

    def record_decision(
        self,
        envelope: ActionEnvelope,
        decision: Decision,
        *,
        initiating_principal_id: str | None = None,
        effective_principal_id: str | None = None,
        delegating_principal_id: str | None = None,
        delegation_grant_id: str | None = None,
        auth_method: str | None = None,
        auth_assurance: str | None = None,
        provenance_digest: str | None = None,
        taint_level: str | None = None,
        claimed_identity: str | None = None,
    ) -> ReceiptRecord:
        """Persist an immutable decision record and envelope atomically (I5)."""
        return self._append_record(
            record_type="decision",
            crossing_id=envelope.crossing_id,
            session_id=envelope.session_id,
            canonical_hash=envelope.canonical_hash,
            policy_version=decision.policy_version,
            verdict=decision.verdict.value,
            rule_id=decision.rule_id,
            reason=decision.reason[:1000],
            risk_tags=decision.risk_tags,
            shadow=decision.shadow,
            status=None,
            result_hash=None,
            error=None,
            ts=envelope.ts,
            envelope=envelope,
            initiating_principal_id=initiating_principal_id,
            effective_principal_id=effective_principal_id,
            delegating_principal_id=delegating_principal_id,
            delegation_grant_id=delegation_grant_id,
            auth_method=auth_method,
            auth_assurance=auth_assurance,
            provenance_digest=provenance_digest,
            taint_level=taint_level,
            claimed_identity=claimed_identity,
            tenant_id=envelope.tenant_id,
        )

    def get_envelope(
        self, crossing_id: str, *, verify_integrity: bool = True
    ) -> dict[str, Any] | None:
        """Retrieve stored envelope payload for a crossing if available.

        If verify_integrity is True, checks that the stored action payload's
        recomputed canonical hash matches the recorded canonical_hash.
        """
        conn = self._connect()
        try:
            cur = conn.execute(
                "SELECT envelope_json FROM action_envelopes WHERE crossing_id = ?;",
                (crossing_id,),
            )
            row = cur.fetchone()
            if row and row[0]:
                data = json.loads(row[0])
                if not isinstance(data, dict):
                    return None
                if verify_integrity and "canonical_hash" in data:
                    action_data = data.get("action")
                    agent_data = data.get("agent")
                    if isinstance(action_data, dict) and isinstance(agent_data, dict):
                        act_spec = ActionSpec(
                            tool=str(action_data.get("tool", "")),
                            verb=str(action_data.get("verb", "other")),
                            resource=str(action_data.get("resource", "")),
                            params=action_data.get("params") or {},
                            idempotency_key=action_data.get("idempotency_key"),
                        )
                        computed = compute_action_hash(
                            envelope_version=str(data.get("envelope_version", "1")),
                            session_id=str(data.get("session_id", "")),
                            agent_id=str(agent_data.get("id", "")),
                            action=act_spec,
                        )
                        if computed != data["canonical_hash"]:
                            return None
                return data
            return None
        except sqlite3.Error:
            return None
        finally:
            conn.close()

    def record_outcome(
        self,
        *,
        crossing_id: str,
        session_id: str,
        canonical_hash: str,
        policy_version: str,
        status: OutcomeStatus,
        result_hash: str | None = None,
        error: str | None = None,
        reason: str | None = None,
        evidence_status: str | None = None,
        observation: ObservationRecord | None = None,
        initiating_principal_id: str | None = None,
        effective_principal_id: str | None = None,
        delegating_principal_id: str | None = None,
        delegation_grant_id: str | None = None,
        auth_method: str | None = None,
        auth_assurance: str | None = None,
        provenance_digest: str | None = None,
        taint_level: str | None = None,
        claimed_identity: str | None = None,
        tenant_id: str = "default",
    ) -> ReceiptRecord:
        """Append an immutable outcome record (success, failure, unknown, or blocked)."""
        if status not in _VALID_OUTCOMES:
            raise ReceiptError(f"Invalid outcome status: {status!r}")
        safe_error = error[:1000] if error is not None else None
        safe_reason = reason[:1000] if reason is not None else None

        # Derive evidence_status if not explicitly supplied
        ev_status = evidence_status
        if ev_status is None:
            if status == "unknown":
                ev_status = "unknown"
            elif safe_reason == "caller-reported":
                ev_status = "caller_reported"
            else:
                ev_status = "locally_observed"
        elif ev_status not in _VALID_EVIDENCE_STATUSES:
            valid_statuses = sorted(_VALID_EVIDENCE_STATUSES)
            raise ReceiptError(
                f"Invalid evidence status: {ev_status!r}; expected one of {valid_statuses}"
            )

        return self._append_record(
            record_type="outcome",
            crossing_id=crossing_id,
            session_id=session_id,
            canonical_hash=canonical_hash,
            policy_version=policy_version,
            verdict=None,
            rule_id=None,
            reason=safe_reason,
            risk_tags=(),
            shadow=False,
            status=status,
            result_hash=result_hash,
            error=safe_error,
            evidence_status=ev_status,
            observation=observation,
            initiating_principal_id=initiating_principal_id,
            effective_principal_id=effective_principal_id,
            delegating_principal_id=delegating_principal_id,
            delegation_grant_id=delegation_grant_id,
            auth_method=auth_method,
            auth_assurance=auth_assurance,
            provenance_digest=provenance_digest,
            taint_level=taint_level,
            claimed_identity=claimed_identity,
            tenant_id=tenant_id,
        )

    def save_delegation_grant(self, grant: Any) -> None:
        """Persist a DelegationGrant in SQLite for restart durability."""
        conn = self._connect()
        try:
            with conn:
                conn.execute(
                    """
                    INSERT OR REPLACE INTO delegation_grants (
                        grant_id, delegator_id, delegatee_id, parent_grant_id,
                        revoked, expires_at, grant_json
                    ) VALUES (?, ?, ?, ?, ?, ?, ?);
                    """,
                    (
                        grant.grant_id,
                        grant.delegator_id,
                        grant.delegatee_id,
                        grant.parent_grant_id,
                        1 if grant.revoked else 0,
                        grant.expires_at,
                        canonicalize_json(grant.to_dict()),
                    ),
                )
        except sqlite3.Error as exc:
            raise ReceiptError(f"Failed to persist delegation grant: {exc}") from exc
        finally:
            conn.close()

    def load_delegation_grants(self) -> list[dict[str, Any]]:
        """Load all persisted delegation grant dicts from SQLite."""
        conn = self._connect()
        try:
            rows = conn.execute("SELECT grant_json FROM delegation_grants;").fetchall()
            return [json.loads(str(r[0])) for r in rows if r and r[0]]
        except sqlite3.Error as exc:
            raise ReceiptError(f"Failed to load delegation grants: {exc}") from exc
        finally:
            conn.close()

    def mark_delegation_grant_revoked(self, grant_id: str) -> None:
        """Mark a persisted delegation grant as revoked."""
        conn = self._connect()
        try:
            with conn:
                conn.execute(
                    "UPDATE delegation_grants SET revoked = 1 WHERE grant_id = ?;",
                    (grant_id,),
                )
        except sqlite3.Error as exc:
            raise ReceiptError(f"Failed to mark delegation grant revoked: {exc}") from exc
        finally:
            conn.close()

    def save_revocation(
        self,
        *,
        kind: str,
        target_id: str,
        reason: str = "manual_revocation",
        revoked_by: str | None = None,
    ) -> None:
        """Persist a credential, principal, or session revocation in SQLite."""
        rev_key = f"{kind}:{target_id}"
        conn = self._connect()
        try:
            with conn:
                conn.execute(
                    """
                    INSERT OR REPLACE INTO revoked_credentials (
                        revocation_key, kind, target_id, reason, revoked_by, revoked_at
                    ) VALUES (?, ?, ?, ?, ?, ?);
                    """,
                    (rev_key, kind, target_id, reason, revoked_by, time.time()),
                )
        except sqlite3.Error as exc:
            raise ReceiptError(f"Failed to persist revocation: {exc}") from exc
        finally:
            conn.close()

    def load_revocations(self) -> list[dict[str, Any]]:
        """Load persisted revocations from SQLite."""
        conn = self._connect()
        try:
            rows = conn.execute(
                "SELECT kind, target_id, reason, revoked_by, revoked_at FROM revoked_credentials;"
            ).fetchall()
            return [
                {
                    "kind": str(r[0]),
                    "target_id": str(r[1]),
                    "reason": r[2],
                    "revoked_by": r[3],
                    "revoked_at": float(r[4]),
                }
                for r in rows
            ]
        except sqlite3.Error as exc:
            raise ReceiptError(f"Failed to load revocations: {exc}") from exc
        finally:
            conn.close()

    def get_decision_receipt(self, crossing_id: str) -> ReceiptRecord | None:
        """Fetch the decision receipt record for a crossing_id if one exists."""
        conn = self._connect()
        try:
            row = conn.execute(
                f"""
                SELECT {_RECEIPT_SELECT_COLS}
                FROM receipts
                WHERE crossing_id = ? AND record_type = 'decision'
                ORDER BY seq DESC LIMIT 1;
                """,  # noqa: S608
                (crossing_id,),
            ).fetchone()
            if row is None:
                return None
            return _row_to_receipt_record(row)
        except sqlite3.Error as exc:
            raise ReceiptError(f"Failed to fetch decision receipt: {exc}") from exc
        finally:
            conn.close()

    def get_outcome_receipt(
        self, crossing_id: str, *, apply_reconciliation: bool = True
    ) -> ReceiptRecord | None:
        """Fetch the outcome receipt record for a crossing_id if one exists."""
        conn = self._connect()
        try:
            row = conn.execute(
                f"""
                SELECT {_RECEIPT_SELECT_COLS}
                FROM receipts
                WHERE crossing_id = ? AND record_type = 'outcome'
                ORDER BY seq DESC LIMIT 1;
                """,  # noqa: S608
                (crossing_id,),
            ).fetchone()
            if row is None:
                return None
            rec = _row_to_receipt_record(row)
            if apply_reconciliation:
                recon_row = conn.execute(
                    """
                    SELECT reconciled_status, evidence_status, reason
                    FROM outcome_reconciliations
                    WHERE crossing_id = ?
                    ORDER BY rowid DESC LIMIT 1;
                    """,
                    (crossing_id,),
                ).fetchone()
                if recon_row is not None:
                    reconciled_status, ev_status, recon_reason = recon_row
                    safe_reason = f"{rec.reason or ''} [reconciled: {recon_reason}]".strip()
                    return dataclasses.replace(
                        rec,
                        status=str(reconciled_status),
                        evidence_status=str(ev_status),
                        reason=safe_reason,
                    )
            return rec
        except sqlite3.Error as exc:
            raise ReceiptError(f"Failed to fetch outcome receipt: {exc}") from exc
        finally:
            conn.close()

    def record_reconciliation(
        self,
        *,
        crossing_id: str,
        status: OutcomeStatus,
        evidence_status: str,
        reason: str,
        observation: ObservationRecord | None = None,
        reconciler_id: str = "boundary",
    ) -> ReceiptRecord:
        """Safely record an outcome reconciliation for an existing unknown outcome."""
        existing = self.get_outcome_receipt(crossing_id, apply_reconciliation=False)
        if existing is None:
            raise ReceiptError(
                f"No existing outcome found to reconcile for crossing '{crossing_id}'"
            )
        if existing.status not in ("unknown", None):
            raise ReceiptError(
                f"Cannot reconcile outcome with terminal status '{existing.status}' "
                f"for crossing '{crossing_id}'"
            )

        reconciliation_id = f"recon_{uuid.uuid4().hex[:16]}"
        now_ts = utc_now_iso()
        obs_id = observation.observation_id if observation is not None else None

        conn = self._connect()
        try:
            conn.execute("BEGIN IMMEDIATE;")
            if observation is not None:
                conn.execute(
                    """
                    INSERT OR IGNORE INTO observations (
                        observation_id, crossing_id, subject_resource, claim, status,
                        observed_digest, observed_at, expires_at, verifier_id,
                        verifier_version, trust_domain, metadata_json, error, observation_hash,
                        verification_id, claim_id, canonical_action_hash,
                        expected_postcondition, expected_digest, executor_principal_id,
                        verifier_principal_id, policy_version, verification_context_hash,
                        consumed_at, consumed_by_crossing_id, consumed_by_claim_id
                    ) VALUES (
                        ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?,
                        ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?
                    );
                    """,
                    self._obs_insert_params(observation),
                )
            conn.execute(
                """
                INSERT INTO outcome_reconciliations (
                    reconciliation_id, crossing_id, original_status, reconciled_status,
                    evidence_status, reason, observation_id, reconciled_at, reconciler_id
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?);
                """,
                (
                    reconciliation_id,
                    crossing_id,
                    existing.status or "unknown",
                    status,
                    evidence_status,
                    reason,
                    obs_id,
                    now_ts,
                    reconciler_id,
                ),
            )

            # Phase 7: Synchronize action_lifecycle state upon reconciliation
            target_lifecycle_state = (
                "succeeded"
                if status == "success"
                else ("failed" if status == "failure" else "unknown")
            )
            lf_row = conn.execute(
                "SELECT current_state FROM action_lifecycle WHERE crossing_id = ?;",
                (crossing_id,),
            ).fetchone()
            if lf_row is not None:
                from_lf_state = str(lf_row[0])
                conn.execute(
                    "UPDATE action_lifecycle SET current_state = ?, updated_at = ? "
                    "WHERE crossing_id = ?;",
                    (target_lifecycle_state, now_ts, crossing_id),
                )
                tr_id = f"tr_{uuid.uuid4().hex[:16]}"
                conn.execute(
                    "INSERT INTO action_transitions "
                    "(transition_id, crossing_id, from_state, to_state, "
                    "transitioned_at, actor_id, reason) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?);",
                    (
                        tr_id,
                        crossing_id,
                        from_lf_state,
                        target_lifecycle_state,
                        now_ts,
                        reconciler_id,
                        f"reconciled: {reason}",
                    ),
                )

            # Phase 7: Finalize any associated idempotency record
            idemp_status = (
                "completed"
                if status == "success"
                else ("failed" if status == "failure" else "reconciliation_required")
            )
            conn.execute(
                "UPDATE idempotency_records SET status = ?, response_json = ? "
                "WHERE crossing_id = ?;",
                (idemp_status, json.dumps({"status": status, "reason": reason}), crossing_id),
            )
            conn.execute("COMMIT;")
        except sqlite3.Error as exc:
            with contextlib.suppress(sqlite3.Error):
                conn.execute("ROLLBACK;")
            raise ReceiptError(f"Failed to record outcome reconciliation: {exc}") from exc
        finally:
            conn.close()

        safe_reason = f"{existing.reason or ''} [reconciled: {reason}]".strip()
        return dataclasses.replace(
            existing,
            status=status,
            evidence_status=evidence_status,
            reason=safe_reason,
        )

    def get_reconciliation(self, crossing_id: str) -> dict[str, Any] | None:
        """Fetch latest outcome reconciliation record for a crossing if one exists."""
        conn = self._connect()
        try:
            row = conn.execute(
                """
                SELECT reconciliation_id, crossing_id, original_status, reconciled_status,
                       evidence_status, reason, observation_id, reconciled_at, reconciler_id
                FROM outcome_reconciliations
                WHERE crossing_id = ?
                ORDER BY rowid DESC LIMIT 1;
                """,
                (crossing_id,),
            ).fetchone()
            if row is None:
                return None
            return {
                "reconciliation_id": str(row[0]),
                "crossing_id": str(row[1]),
                "original_status": str(row[2]),
                "reconciled_status": str(row[3]),
                "evidence_status": str(row[4]),
                "reason": str(row[5]) if row[5] is not None else None,
                "observation_id": str(row[6]) if row[6] is not None else None,
                "reconciled_at": str(row[7]),
                "reconciler_id": str(row[8]),
            }
        except sqlite3.Error as exc:
            raise ReceiptError(f"Failed to fetch reconciliation: {exc}") from exc
        finally:
            conn.close()

    def has_outcome_receipt(self, crossing_id: str) -> bool:
        """Return True if an outcome receipt already exists for crossing_id."""
        conn = self._connect()
        try:
            row = conn.execute(
                "SELECT 1 FROM receipts WHERE crossing_id = ? AND record_type = 'outcome' LIMIT 1;",
                (crossing_id,),
            ).fetchone()
            return row is not None
        except sqlite3.Error as exc:
            raise ReceiptError(f"Failed to check outcome receipt: {exc}") from exc
        finally:
            conn.close()

    def recover_pending_outcomes(self) -> list[ReceiptRecord]:
        """Mark interrupted execution decisions without outcome records as ``unknown``."""
        conn = self._connect()
        try:
            rows = conn.execute(
                """
                SELECT d.crossing_id, d.session_id, d.canonical_hash, d.policy_version, d.tenant_id
                FROM receipts d
                WHERE d.record_type = 'decision'
                  AND d.verdict IN ('allow', 'allow_with_constraints')
                  AND NOT EXISTS (
                      SELECT 1 FROM receipts o
                      WHERE o.crossing_id = d.crossing_id
                        AND o.record_type = 'outcome'
                  )
                  AND NOT EXISTS (
                      SELECT 1 FROM action_lifecycle al
                      WHERE al.crossing_id = d.crossing_id
                        AND al.current_state IN ('created', 'authorized')
                  )
                ORDER BY d.seq ASC;
                """
            ).fetchall()
        except sqlite3.Error as exc:
            raise ReceiptError(f"Failed to scan pending outcomes: {exc}") from exc
        finally:
            conn.close()

        recovered: list[ReceiptRecord] = []
        for crossing_id, session_id, canonical_hash, policy_version, tenant_id in rows:
            rec = self.record_outcome(
                crossing_id=str(crossing_id),
                session_id=str(session_id),
                canonical_hash=str(canonical_hash),
                policy_version=str(policy_version),
                status="unknown",
                error="Recovered interrupted execution without outcome record",
                tenant_id=str(tenant_id or "default"),
            )
            recovered.append(rec)
        return recovered

    def iter_records_stream(
        self,
        *,
        chunk_size: int = 500,
        start_seq: int = 1,
        reverse: bool = False,
    ) -> Iterator[ReceiptRecord]:
        """Yield stored receipt records in bounded chunks without loading the entire DB."""
        effective_chunk = max(1, chunk_size)
        conn = self._connect()
        try:
            cursor = conn.cursor()
            if reverse:
                cursor.execute(
                    f"""
                    SELECT {_RECEIPT_SELECT_COLS}
                    FROM receipts
                    WHERE seq <= ?
                    ORDER BY seq DESC;
                    """,  # noqa: S608
                    (start_seq if start_seq > 1 else 999999999999,),
                )
            else:
                cursor.execute(
                    f"""
                    SELECT {_RECEIPT_SELECT_COLS}
                    FROM receipts
                    WHERE seq >= ?
                    ORDER BY seq ASC;
                    """,  # noqa: S608
                    (start_seq,),
                )

            while True:
                rows = cursor.fetchmany(effective_chunk)
                if not rows:
                    break
                for row in rows:
                    yield _row_to_receipt_record(row)
        except sqlite3.Error as exc:
            raise ReceiptError(f"Failed to stream receipt records: {exc}") from exc
        finally:
            conn.close()

    def iter_records(self) -> list[ReceiptRecord]:
        """Return all stored receipt records in sequence order."""
        return list(self.iter_records_stream())

    def archive_records(
        self,
        *,
        before_seq: int,
        archive_db_path: str | Path,
        delete_from_source: bool = False,
    ) -> int:
        """Archive records older than before_seq to a target archive SQLite database.

        Preserves action envelopes, receipts, and hash chain.
        Returns the number of receipt records archived.
        """
        if before_seq <= 1:
            return 0

        archive_store = ReceiptStore(archive_db_path)
        source_conn = self._connect()
        archive_conn = archive_store._connect()

        try:
            # Read rows to archive
            rows = source_conn.execute(
                f"""
                SELECT {_RECEIPT_SELECT_COLS}
                FROM receipts
                WHERE seq < ?
                ORDER BY seq ASC;
                """,  # noqa: S608
                (before_seq,),
            ).fetchall()

            if not rows:
                return 0

            crossing_ids = list({str(r[2]) for r in rows})
            placeholders = ",".join("?" for _ in crossing_ids)

            envelope_rows = source_conn.execute(
                f"""
                SELECT crossing_id, envelope_json
                FROM action_envelopes
                WHERE crossing_id IN ({placeholders});
                """,  # noqa: S608
                crossing_ids,
            ).fetchall()

            with archive_conn:
                archive_conn.executemany(
                    """
                    INSERT OR REPLACE INTO action_envelopes
                        (crossing_id, envelope_json)
                    VALUES (?, ?);
                    """,
                    envelope_rows,
                )
                archive_conn.executemany(
                    f"""
                    INSERT OR REPLACE INTO receipts
                        ({_RECEIPT_SELECT_COLS})
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?,
                              ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);
                    """,  # noqa: S608
                    rows,
                )

            if delete_from_source:
                with source_conn:
                    source_conn.execute("DELETE FROM receipts WHERE seq < ?;", (before_seq,))
                    source_conn.execute(
                        f"DELETE FROM action_envelopes WHERE crossing_id IN ({placeholders});",  # noqa: S608
                        crossing_ids,
                    )

            return len(rows)
        except sqlite3.Error as exc:
            raise ReceiptError(f"Archival failed: {exc}") from exc
        finally:
            source_conn.close()
            archive_conn.close()

    def get_latest_record(self) -> ReceiptRecord | None:
        """Fetch the most recent receipt record without scanning entire log."""
        conn = self._connect()
        try:
            row = conn.execute(
                f"""
                SELECT {_RECEIPT_SELECT_COLS}
                FROM receipts
                ORDER BY seq DESC LIMIT 1;
                """  # noqa: S608
            ).fetchone()
            if row is None:
                return None
            return _row_to_receipt_record(row)
        except sqlite3.Error as exc:
            raise ReceiptError(f"Failed to fetch latest record: {exc}") from exc
        finally:
            conn.close()

    def record_count(self) -> int:
        """Return total count of persisted receipt records."""
        conn = self._connect()
        try:
            return int(conn.execute("SELECT COUNT(*) FROM receipts;").fetchone()[0])
        except sqlite3.Error as exc:
            raise ReceiptError(f"Failed to count receipt records: {exc}") from exc
        finally:
            conn.close()

    def add_pending_approval(
        self,
        *,
        envelope: ActionEnvelope,
        decision: Decision,
        ttl_seconds: float = 300.0,
        approval_context_hash: str | None = None,
        tenant_id: str | None = None,
        required_approvals: int = 1,
        requester_id: str | None = None,
    ) -> PendingApprovalRecord:
        """Persist a pending approval in SQLite WAL surviving process restarts."""
        eff_tenant = (tenant_id or envelope.tenant_id or "default").strip() or "default"
        req_approvals = max(1, int(required_approvals))
        now = time.time()
        expires_at = now + ttl_seconds
        risk_json = canonicalize_json(list(decision.risk_tags))
        params_json = canonicalize_json(envelope.action.params)
        approval_ctx_hash = approval_context_hash or compute_approval_context_hash(
            envelope=envelope,
            policy_version=decision.policy_version,
            tenant_id=eff_tenant,
        )
        conn = self._connect()
        try:
            conn.execute("BEGIN IMMEDIATE;")
            conn.execute(
                "DELETE FROM approval_decisions WHERE crossing_id = ?;",
                (envelope.crossing_id,),
            )
            conn.execute(
                """
                INSERT OR REPLACE INTO pending_approvals (
                    crossing_id, session_id, canonical_hash, tool, verb,
                    resource, risk_tags_json, reason, params_json, ts,
                    expires_at, status, resolution_ts, approval_context_hash,
                    tenant_id, required_approvals, requester_id
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'pending', NULL, ?, ?, ?, ?);
                """,
                (
                    envelope.crossing_id,
                    envelope.session_id,
                    envelope.canonical_hash,
                    envelope.action.tool,
                    envelope.action.verb,
                    envelope.action.resource,
                    risk_json,
                    decision.reason[:1000],
                    params_json,
                    envelope.ts,
                    expires_at,
                    approval_ctx_hash,
                    eff_tenant,
                    req_approvals,
                    requester_id,
                ),
            )
            conn.execute("COMMIT;")
        except sqlite3.Error as exc:
            with contextlib.suppress(sqlite3.Error):
                conn.execute("ROLLBACK;")
            raise ReceiptError(f"Failed to persist pending approval: {exc}") from exc
        finally:
            conn.close()

        return PendingApprovalRecord(
            crossing_id=envelope.crossing_id,
            session_id=envelope.session_id,
            canonical_hash=envelope.canonical_hash,
            tool=envelope.action.tool,
            verb=envelope.action.verb,
            resource=envelope.action.resource,
            risk_tags=decision.risk_tags,
            reason=decision.reason[:1000],
            params=dict(envelope.action.params),
            ts=envelope.ts,
            expires_at=expires_at,
            status="pending",
            resolution_ts=None,
            approval_context_hash=approval_ctx_hash,
            tenant_id=eff_tenant,
            required_approvals=req_approvals,
            requester_id=requester_id,
        )

    def cleanup_expired_approvals(self) -> int:
        """Mark pending or approved approvals whose TTL has expired as 'expired'."""
        now = time.time()
        conn = self._connect()
        try:
            conn.execute("BEGIN IMMEDIATE;")
            cur = conn.execute(
                "UPDATE pending_approvals SET status = 'expired', resolution_ts = ? "
                "WHERE status IN ('pending', 'approved') AND expires_at <= ?;",
                (utc_now_iso(), now),
            )
            count = cur.rowcount
            conn.execute("COMMIT;")
            return count
        except sqlite3.Error as exc:
            with contextlib.suppress(sqlite3.Error):
                conn.execute("ROLLBACK;")
            raise ReceiptError(f"Failed to cleanup expired approvals: {exc}") from exc
        finally:
            conn.close()

    def recover_pending_approvals(self) -> int:
        """Recover pending approvals state upon service startup."""
        return self.cleanup_expired_approvals()

    def list_pending_approvals(
        self,
        *,
        status: str | None = "pending",
        limit: int = 100,
        tenant_id: str | None = None,
    ) -> list[PendingApprovalRecord]:
        """List pending approvals matching status, ordered by expiration."""
        self.cleanup_expired_approvals()
        conn = self._connect()
        try:
            _cols = (
                "SELECT crossing_id, session_id, canonical_hash, tool, verb, "
                "resource, risk_tags_json, reason, params_json, ts, expires_at, "
                "status, resolution_ts, approver_id, approval_context_hash, tenant_id, "
                "required_approvals, requester_id "
                "FROM pending_approvals "
            )
            if status is not None and tenant_id is not None:
                cur = conn.execute(
                    _cols + "WHERE status = ? AND tenant_id = ? ORDER BY expires_at ASC LIMIT ?;",
                    (status, tenant_id, limit),
                )
            elif status is not None:
                cur = conn.execute(
                    _cols + "WHERE status = ? ORDER BY expires_at ASC LIMIT ?;",
                    (status, limit),
                )
            elif tenant_id is not None:
                cur = conn.execute(
                    _cols + "WHERE tenant_id = ? ORDER BY ts DESC LIMIT ?;",
                    (tenant_id, limit),
                )
            else:
                cur = conn.execute(
                    _cols + "ORDER BY ts DESC LIMIT ?;",
                    (limit,),
                )
            rows = cur.fetchall()
        except sqlite3.Error as exc:
            raise ReceiptError(f"Failed to list pending approvals: {exc}") from exc
        finally:
            conn.close()

        out: list[PendingApprovalRecord] = []
        for r in rows:
            risk_list = json.loads(str(r[6]))
            params_dict = json.loads(str(r[8]))
            out.append(
                PendingApprovalRecord(
                    crossing_id=str(r[0]),
                    session_id=str(r[1]),
                    canonical_hash=str(r[2]),
                    tool=str(r[3]),
                    verb=str(r[4]),
                    resource=str(r[5]),
                    risk_tags=tuple(str(t) for t in risk_list),
                    reason=str(r[7]),
                    params=params_dict,
                    ts=str(r[9]),
                    expires_at=float(r[10]),
                    status=str(r[11]),  # type: ignore[arg-type]
                    resolution_ts=str(r[12]) if r[12] is not None else None,
                    approver_id=str(r[13]) if len(r) > 13 and r[13] is not None else None,
                    approval_context_hash=(
                        str(r[14]) if len(r) > 14 and r[14] is not None else None
                    ),
                    tenant_id=str(r[15]) if len(r) > 15 and r[15] is not None else "default",
                    required_approvals=int(r[16]) if len(r) > 16 and r[16] is not None else 1,
                    requester_id=str(r[17]) if len(r) > 17 and r[17] is not None else None,
                )
            )
        return out

    def get_pending_approval(
        self, crossing_id: str, *, tenant_id: str | None = None
    ) -> PendingApprovalRecord | None:
        """Fetch pending approval record by crossing_id (optionally tenant-scoped)."""
        self.cleanup_expired_approvals()
        conn = self._connect()
        try:
            _cols = (
                "SELECT crossing_id, session_id, canonical_hash, tool, verb, "
                "resource, risk_tags_json, reason, params_json, ts, expires_at, "
                "status, resolution_ts, approver_id, approval_context_hash, tenant_id, "
                "required_approvals, requester_id "
                "FROM pending_approvals "
            )
            if tenant_id is not None:
                cur = conn.execute(
                    _cols + "WHERE crossing_id = ? AND tenant_id = ?;",
                    (crossing_id, tenant_id),
                )
            else:
                cur = conn.execute(
                    _cols + "WHERE crossing_id = ?;",
                    (crossing_id,),
                )
            r = cur.fetchone()
            if r is None:
                return None
            risk_list = json.loads(str(r[6]))
            params_dict = json.loads(str(r[8]))
            return PendingApprovalRecord(
                crossing_id=str(r[0]),
                session_id=str(r[1]),
                canonical_hash=str(r[2]),
                tool=str(r[3]),
                verb=str(r[4]),
                resource=str(r[5]),
                risk_tags=tuple(str(t) for t in risk_list),
                reason=str(r[7]),
                params=params_dict,
                ts=str(r[9]),
                expires_at=float(r[10]),
                status=str(r[11]),  # type: ignore[arg-type]
                resolution_ts=str(r[12]) if r[12] is not None else None,
                approver_id=str(r[13]) if len(r) > 13 and r[13] is not None else None,
                approval_context_hash=(
                    str(r[14]) if len(r) > 14 and r[14] is not None else None
                ),
                tenant_id=str(r[15]) if len(r) > 15 and r[15] is not None else "default",
                required_approvals=int(r[16]) if len(r) > 16 and r[16] is not None else 1,
                requester_id=str(r[17]) if len(r) > 17 and r[17] is not None else None,
            )
        except sqlite3.Error as exc:
            raise ReceiptError(f"Failed to get pending approval: {exc}") from exc
        finally:
            conn.close()

    def resolve_pending_approval(
        self,
        crossing_id: str,
        *,
        approved: bool,
        approver_id: str | None = None,
        tenant_id: str | None = None,
        reason: str | None = None,
    ) -> PendingApprovalRecord | None:
        """Resolve a pending approval (with optional multi-approver quorum) and record history."""
        self.cleanup_expired_approvals()
        now = time.time()
        now_iso = utc_now_iso()
        eff_approver = (approver_id or "operator").strip()
        conn = self._connect()
        try:
            conn.execute("BEGIN IMMEDIATE;")
            if tenant_id is not None:
                row = conn.execute(
                    "SELECT tenant_id, required_approvals, approval_context_hash "
                    "FROM pending_approvals "
                    "WHERE crossing_id = ? AND tenant_id = ? "
                    "AND status = 'pending' AND expires_at > ?;",
                    (crossing_id, tenant_id, now),
                ).fetchone()
            else:
                row = conn.execute(
                    "SELECT tenant_id, required_approvals, approval_context_hash "
                    "FROM pending_approvals "
                    "WHERE crossing_id = ? AND status = 'pending' AND expires_at > ?;",
                    (crossing_id, now),
                ).fetchone()
            if row is None:
                conn.execute("ROLLBACK;")
                return None

            rec_tenant = str(row[0] or "default")
            req_approvals = max(1, int(row[1] or 1))
            ctx_hash = str(row[2]) if row[2] is not None else None
            decision_val = "approve" if approved else "reject"
            dec_id = f"apdec_{uuid.uuid4().hex[:16]}"
            conn.execute(
                """
                INSERT INTO approval_decisions (
                    decision_id, crossing_id, tenant_id, approver_id,
                    decision, reason, approval_context_hash, ts
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?);
                """,
                (
                    dec_id,
                    crossing_id,
                    rec_tenant,
                    eff_approver,
                    decision_val,
                    reason,
                    ctx_hash,
                    now_iso,
                ),
            )

            if not approved:
                conn.execute(
                    "UPDATE pending_approvals SET status = 'rejected', "
                    "resolution_ts = ?, approver_id = ? WHERE crossing_id = ?;",
                    (now_iso, eff_approver, crossing_id),
                )
            else:
                distinct_cnt = int(
                    conn.execute(
                        "SELECT COUNT(DISTINCT lower(approver_id)) FROM approval_decisions "
                        "WHERE crossing_id = ? AND decision = 'approve';",
                        (crossing_id,),
                    ).fetchone()[0]
                )
                if distinct_cnt >= req_approvals:
                    conn.execute(
                        "UPDATE pending_approvals SET status = 'approved', "
                        "resolution_ts = ?, approver_id = ? WHERE crossing_id = ?;",
                        (now_iso, eff_approver, crossing_id),
                    )
            conn.execute("COMMIT;")
        except sqlite3.Error as exc:
            with contextlib.suppress(sqlite3.Error):
                conn.execute("ROLLBACK;")
            raise ReceiptError(f"Failed to resolve pending approval: {exc}") from exc
        finally:
            conn.close()

        return self.get_pending_approval(crossing_id, tenant_id=tenant_id)

    def revoke_pending_approval(
        self,
        crossing_id: str,
        *,
        revoked_by: str,
        reason: str | None = None,
        tenant_id: str | None = None,
    ) -> PendingApprovalRecord | None:
        """Revoke a pending or approved (unconsumed) approval before execution."""
        now_iso = utc_now_iso()
        conn = self._connect()
        try:
            conn.execute("BEGIN IMMEDIATE;")
            if tenant_id is not None:
                row = conn.execute(
                    "SELECT tenant_id, approval_context_hash FROM pending_approvals "
                    "WHERE crossing_id = ? AND tenant_id = ? "
                    "AND status IN ('pending', 'approved');",
                    (crossing_id, tenant_id),
                ).fetchone()
            else:
                row = conn.execute(
                    "SELECT tenant_id, approval_context_hash FROM pending_approvals "
                    "WHERE crossing_id = ? AND status IN ('pending', 'approved');",
                    (crossing_id,),
                ).fetchone()
            if row is None:
                conn.execute("ROLLBACK;")
                return None

            rec_tenant = str(row[0] or "default")
            ctx_hash = str(row[1]) if row[1] is not None else None
            try:
                conn.execute(
                    "UPDATE pending_approvals SET status = 'revoked', "
                    "resolution_ts = ?, approver_id = ? WHERE crossing_id = ?;",
                    (now_iso, revoked_by, crossing_id),
                )
            except sqlite3.IntegrityError:
                # Backwards compatibility for pre-Phase 6 CHECK constraints
                conn.execute(
                    "UPDATE pending_approvals SET status = 'rejected', "
                    "resolution_ts = ?, approver_id = ? WHERE crossing_id = ?;",
                    (now_iso, revoked_by, crossing_id),
                )

            conn.execute(
                """
                INSERT INTO approval_decisions (
                    decision_id, crossing_id, tenant_id, approver_id,
                    decision, reason, approval_context_hash, ts
                ) VALUES (?, ?, ?, ?, 'revoke', ?, ?, ?);
                """,
                (
                    f"apdec_{uuid.uuid4().hex[:16]}",
                    crossing_id,
                    rec_tenant,
                    revoked_by,
                    reason or "revoked",
                    ctx_hash,
                    now_iso,
                ),
            )
            conn.execute("COMMIT;")
        except sqlite3.Error as exc:
            with contextlib.suppress(sqlite3.Error):
                conn.execute("ROLLBACK;")
            raise ReceiptError(f"Failed to revoke approval: {exc}") from exc
        finally:
            conn.close()

        return self.get_pending_approval(crossing_id, tenant_id=tenant_id)

    def list_approval_decisions(
        self,
        crossing_id: str,
        *,
        tenant_id: str | None = None,
    ) -> list[dict[str, Any]]:
        """List all approval/rejection/revocation decisions for a crossing."""
        conn = self._connect()
        try:
            _cols = (
                "SELECT decision_id, crossing_id, tenant_id, approver_id, "
                "decision, reason, approval_context_hash, ts FROM approval_decisions "
            )
            if tenant_id is not None:
                rows = conn.execute(
                    _cols + "WHERE crossing_id = ? AND tenant_id = ? ORDER BY ts ASC;",
                    (crossing_id, tenant_id),
                ).fetchall()
            else:
                rows = conn.execute(
                    _cols + "WHERE crossing_id = ? ORDER BY ts ASC;",
                    (crossing_id,),
                ).fetchall()
            return [
                {
                    "decision_id": str(r[0]),
                    "crossing_id": str(r[1]),
                    "tenant_id": str(r[2]),
                    "approver_id": str(r[3]),
                    "decision": str(r[4]),
                    "reason": str(r[5]) if r[5] is not None else None,
                    "approval_context_hash": str(r[6]) if r[6] is not None else None,
                    "ts": str(r[7]),
                }
                for r in rows
            ]
        except sqlite3.Error as exc:
            raise ReceiptError(f"Failed to list approval decisions: {exc}") from exc
        finally:
            conn.close()

    def mark_approval_consumed(self, crossing_id: str) -> bool:
        """Mark an approved crossing as consumed after execution."""
        conn = self._connect()
        try:
            conn.execute("BEGIN IMMEDIATE;")
            cur = conn.execute(
                "UPDATE pending_approvals SET status = 'consumed' "
                "WHERE crossing_id = ? AND status = 'approved';",
                (crossing_id,),
            )
            updated = cur.rowcount > 0
            conn.execute("COMMIT;")
            return updated
        except sqlite3.Error as exc:
            with contextlib.suppress(sqlite3.Error):
                conn.execute("ROLLBACK;")
            raise ReceiptError(f"Failed to mark approval consumed: {exc}") from exc
        finally:
            conn.close()

    def claim_approval_for_execution(
        self, crossing_id: str, *, tenant_id: str | None = None
    ) -> bool:
        """Atomically transition an approved crossing to 'consumed' before execution dispatch.

        Returns True if the approval was valid ('approved' and unexpired) and successfully claimed.
        Returns False if already consumed, expired, rejected, or missing.
        """
        self.cleanup_expired_approvals()
        now = time.time()
        conn = self._connect()
        try:
            conn.execute("BEGIN IMMEDIATE;")
            if tenant_id is not None:
                cur = conn.execute(
                    "UPDATE pending_approvals SET status = 'consumed' "
                    "WHERE crossing_id = ? AND tenant_id = ? "
                    "AND status = 'approved' AND expires_at > ?;",
                    (crossing_id, tenant_id, now),
                )
            else:
                cur = conn.execute(
                    "UPDATE pending_approvals SET status = 'consumed' "
                    "WHERE crossing_id = ? AND status = 'approved' AND expires_at > ?;",
                    (crossing_id, now),
                )
            claimed = cur.rowcount > 0
            conn.execute("COMMIT;")
            return claimed
        except sqlite3.Error as exc:
            with contextlib.suppress(sqlite3.Error):
                conn.execute("ROLLBACK;")
            raise ReceiptError(f"Failed to claim approval for execution: {exc}") from exc
        finally:
            conn.close()

    def query_records(
        self,
        *,
        limit: int = 50,
        offset: int = 0,
        verdict: str | None = None,
        tool: str | None = None,
        status: str | None = None,
        session_id: str | None = None,
        record_type: str | None = None,
        search: str | None = None,
        tenant_id: str | None = None,
    ) -> tuple[list[ReceiptRecord], int]:
        """Query bounded receipts with optional filters and total count."""
        limit = max(1, min(limit, 500))
        offset = max(0, offset)
        where_clauses: list[str] = []
        params: list[Any] = []

        if tenant_id is not None:
            where_clauses.append("r.tenant_id = ?")
            params.append(tenant_id)

        if record_type:
            where_clauses.append("r.record_type = ?")
            params.append(record_type)
        if verdict:
            where_clauses.append("r.verdict = ?")
            params.append(verdict)
        if status:
            where_clauses.append("r.status = ?")
            params.append(status)
        if session_id:
            where_clauses.append("r.session_id = ?")
            params.append(session_id)
        if tool:
            where_clauses.append("json_extract(a.envelope_json, '$.action.tool') = ?")
            params.append(tool)
        if search:
            where_clauses.append(
                "(r.crossing_id LIKE ? OR r.reason LIKE ? OR r.rule_id LIKE ? OR "
                "json_extract(a.envelope_json, '$.action.tool') LIKE ? OR "
                "json_extract(a.envelope_json, '$.action.resource') LIKE ?)"
            )
            term = f"%{search}%"
            params.extend([term, term, term, term, term])

        where_sql = (" WHERE " + " AND ".join(where_clauses)) if where_clauses else ""
        from_sql = " FROM receipts r LEFT JOIN action_envelopes a ON r.crossing_id = a.crossing_id"

        count_sql = f"SELECT COUNT(*) {from_sql}{where_sql};"
        select_sql = (
            "SELECT r.seq, r.record_type, r.crossing_id, r.session_id, r.canonical_hash, "
            "r.policy_version, r.verdict, r.rule_id, r.reason, r.risk_tags_json, "
            "r.shadow, r.status, r.result_hash, r.error, r.ts, r.prev_hash, r.entry_hash, "
            "r.evidence_status, r.initiating_principal_id, r.effective_principal_id, "
            "r.delegating_principal_id, r.delegation_grant_id, r.auth_method, r.auth_assurance, "
            "r.provenance_digest, r.taint_level, r.claimed_identity, r.tenant_id "
            f"{from_sql}{where_sql} ORDER BY r.seq DESC LIMIT ? OFFSET ?;"
        )

        conn = self._connect()
        try:
            total_count = int(conn.execute(count_sql, params).fetchone()[0])
            select_params = list(params) + [limit, offset]
            rows = conn.execute(select_sql, select_params).fetchall()
        except sqlite3.Error as exc:
            raise ReceiptError(f"Failed to query receipts: {exc}") from exc
        finally:
            conn.close()

        records = [_row_to_receipt_record(row) for row in rows]
        return records, total_count

    # --- 8. State Observations (Phase 2) ---

    _OBS_SELECT_COLS = (
        "observation_id, crossing_id, subject_resource, claim, status, "
        "observed_digest, observed_at, expires_at, verifier_id, "
        "verifier_version, trust_domain, metadata_json, error, observation_hash, "
        "verification_id, claim_id, canonical_action_hash, "
        "expected_postcondition, expected_digest, executor_principal_id, "
        "verifier_principal_id, policy_version, verification_context_hash, "
        "consumed_at, consumed_by_crossing_id, consumed_by_claim_id"
    )

    @staticmethod
    def _obs_insert_params(obs: ObservationRecord) -> tuple[Any, ...]:
        return (
            obs.observation_id,
            obs.crossing_id,
            obs.subject_resource,
            obs.claim,
            obs.status,
            obs.observed_digest,
            obs.observed_at,
            obs.expires_at,
            obs.verifier_id,
            obs.verifier_version,
            obs.trust_domain,
            json.dumps(obs.metadata, ensure_ascii=False),
            obs.error,
            obs.observation_hash,
            obs.verification_id,
            obs.claim_id,
            obs.canonical_action_hash,
            obs.expected_postcondition,
            obs.expected_digest,
            obs.executor_principal_id,
            obs.verifier_principal_id,
            obs.policy_version,
            obs.verification_context_hash,
            obs.consumed_at,
            obs.consumed_by_crossing_id,
            obs.consumed_by_claim_id,
        )

    def record_observation(self, obs: ObservationRecord) -> ObservationRecord:
        """Persist a verifiable state observation record."""
        if not obs.verify_integrity():
            raise ObservationError(
                f"Observation '{obs.observation_id}' failed cryptographic integrity check"
            )
        conn = self._connect()
        try:
            conn.execute("BEGIN IMMEDIATE;")
            conn.execute(
                """
                INSERT INTO observations (
                    observation_id, crossing_id, subject_resource, claim, status,
                    observed_digest, observed_at, expires_at, verifier_id,
                    verifier_version, trust_domain, metadata_json, error, observation_hash,
                    verification_id, claim_id, canonical_action_hash,
                    expected_postcondition, expected_digest, executor_principal_id,
                    verifier_principal_id, policy_version, verification_context_hash,
                    consumed_at, consumed_by_crossing_id, consumed_by_claim_id
                ) VALUES (
                    ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?,
                    ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?
                );
                """,
                self._obs_insert_params(obs),
            )
            conn.execute("COMMIT;")
            return obs
        except sqlite3.Error as exc:
            with contextlib.suppress(sqlite3.Error):
                conn.execute("ROLLBACK;")
            raise ReceiptError(f"Failed to record observation: {exc}") from exc
        finally:
            conn.close()

    def consume_observation_for_outcome(
        self,
        observation_id: str,
        *,
        crossing_id: str,
        claim_id: str,
        now: float | None = None,
    ) -> ObservationRecord:
        """Atomically validate and mark an observation as consumed for a single outcome."""
        conn = self._connect()
        try:
            conn.execute("BEGIN IMMEDIATE;")
            row = conn.execute(
                f"SELECT {self._OBS_SELECT_COLS} FROM observations WHERE observation_id = ?;",  # noqa: S608
                (observation_id,),
            ).fetchone()
            if row is None:
                raise ObservationError(f"Observation '{observation_id}' not found")
            obs = self._row_to_observation(row)
            if not obs.verify_integrity():
                raise ObservationError(
                    f"Observation '{observation_id}' failed integrity verification"
                )
            if obs.consumed_at is not None:
                raise ObservationError(
                    f"Observation '{observation_id}' has already been consumed (replayed)"
                )
            if obs.crossing_id != crossing_id:
                raise ObservationError(
                    f"Observation '{observation_id}' belongs to crossing '{obs.crossing_id}', "
                    f"not '{crossing_id}'"
                )
            if obs.claim_id != claim_id:
                raise ObservationError(
                    f"Observation '{observation_id}' belongs to claim '{obs.claim_id}', "
                    f"not '{claim_id}'"
                )
            if not obs.is_fresh(now=now):
                raise ObservationError(
                    f"Observation '{observation_id}' has expired (expires_at={obs.expires_at})"
                )

            consumed_ts = utc_now_iso()
            cur = conn.execute(
                """
                UPDATE observations
                SET consumed_at = ?, consumed_by_crossing_id = ?, consumed_by_claim_id = ?
                WHERE observation_id = ? AND consumed_at IS NULL;
                """,
                (consumed_ts, crossing_id, claim_id, observation_id),
            )
            if cur.rowcount != 1:
                raise ObservationError(
                    f"Observation '{observation_id}' was concurrently consumed"
                )
            conn.execute("COMMIT;")
            return dataclasses.replace(
                obs,
                consumed_at=consumed_ts,
                consumed_by_crossing_id=crossing_id,
                consumed_by_claim_id=claim_id,
            )
        except Exception:
            with contextlib.suppress(sqlite3.Error):
                conn.execute("ROLLBACK;")
            raise
        finally:
            conn.close()

    def get_observation(self, observation_id: str) -> ObservationRecord | None:
        """Fetch a specific observation by ID."""
        conn = self._connect()
        try:
            cur = conn.execute(
                f"SELECT {self._OBS_SELECT_COLS} FROM observations WHERE observation_id = ?;",  # noqa: S608
                (observation_id,),
            )
            row = cur.fetchone()
            if row is None:
                return None
            return self._row_to_observation(row)
        except sqlite3.Error as exc:
            raise ReceiptError(f"Failed to fetch observation: {exc}") from exc
        finally:
            conn.close()

    def get_latest_observation(
        self,
        subject_resource: str,
        claim: str | None = None,
    ) -> ObservationRecord | None:
        """Fetch the most recent observation for a subject resource and optional claim."""
        conn = self._connect()
        try:
            if claim is not None:
                cur = conn.execute(
                    f"""
                    SELECT {self._OBS_SELECT_COLS}
                    FROM observations
                    WHERE subject_resource = ? AND claim = ?
                    ORDER BY observed_at DESC, rowid DESC LIMIT 1;
                    """,  # noqa: S608
                    (subject_resource, claim),
                )
            else:
                cur = conn.execute(
                    f"""
                    SELECT {self._OBS_SELECT_COLS}
                    FROM observations
                    WHERE subject_resource = ?
                    ORDER BY observed_at DESC, rowid DESC LIMIT 1;
                    """,  # noqa: S608
                    (subject_resource,),
                )
            row = cur.fetchone()
            if row is None:
                return None
            return self._row_to_observation(row)
        except sqlite3.Error as exc:
            raise ReceiptError(f"Failed to fetch latest observation: {exc}") from exc
        finally:
            conn.close()

    def list_observations(
        self,
        *,
        crossing_id: str | None = None,
        subject_resource: str | None = None,
        limit: int = 50,
        offset: int = 0,
    ) -> list[ObservationRecord]:
        """List observations with optional filtering and pagination."""
        clamped_limit = max(1, min(limit, 500))
        clamped_offset = max(0, offset)
        conn = self._connect()
        try:
            query = f"SELECT {self._OBS_SELECT_COLS} FROM observations "  # noqa: S608
            params: list[Any] = []
            clauses: list[str] = []
            if crossing_id is not None:
                clauses.append("crossing_id = ?")
                params.append(crossing_id)
            if subject_resource is not None:
                clauses.append("subject_resource = ?")
                params.append(subject_resource)
            if clauses:
                query += " WHERE " + " AND ".join(clauses)
            query += " ORDER BY observed_at DESC, rowid DESC LIMIT ? OFFSET ?;"
            params.extend([clamped_limit, clamped_offset])

            cur = conn.execute(query, tuple(params))
            rows = cur.fetchall()
            return [self._row_to_observation(r) for r in rows]
        except sqlite3.Error as exc:
            raise ReceiptError(f"Failed to list observations: {exc}") from exc
        finally:
            conn.close()

    def count_observations(self, *, subject_resource: str | None = None) -> int:
        """Count total observations, optionally filtered by resource."""
        conn = self._connect()
        try:
            if subject_resource is not None:
                cur = conn.execute(
                    "SELECT COUNT(*) FROM observations WHERE subject_resource = ?;",
                    (subject_resource,),
                )
            else:
                cur = conn.execute("SELECT COUNT(*) FROM observations;")
            row = cur.fetchone()
            return int(row[0]) if row else 0
        except sqlite3.Error as exc:
            raise ReceiptError(f"Failed to count observations: {exc}") from exc
        finally:
            conn.close()

    @staticmethod
    def _row_to_observation(row: tuple[Any, ...]) -> ObservationRecord:
        meta_raw = row[11]
        try:
            meta = json.loads(meta_raw) if isinstance(meta_raw, str) else dict(meta_raw)
        except Exception:
            meta = {}
        ver_ctx_hash = str(row[22]) if len(row) > 22 and row[22] is not None else None
        return ObservationRecord(
            observation_id=str(row[0]),
            observation_version="2" if ver_ctx_hash is not None else "1",
            crossing_id=str(row[1]) if row[1] is not None else None,
            subject_resource=str(row[2]),
            claim=str(row[3]),
            status=row[4],
            observed_digest=str(row[5]) if row[5] is not None else None,
            observed_at=str(row[6]),
            expires_at=str(row[7]) if row[7] is not None else None,
            verifier_id=str(row[8]),
            verifier_version=str(row[9]),
            trust_domain=row[10],
            metadata=meta,
            error=str(row[12]) if row[12] is not None else None,
            observation_hash=str(row[13]),
            verification_id=str(row[14]) if len(row) > 14 and row[14] is not None else None,
            claim_id=str(row[15]) if len(row) > 15 and row[15] is not None else None,
            canonical_action_hash=(
                str(row[16]) if len(row) > 16 and row[16] is not None else None
            ),
            expected_postcondition=(
                str(row[17]) if len(row) > 17 and row[17] is not None else None
            ),
            expected_digest=str(row[18]) if len(row) > 18 and row[18] is not None else None,
            executor_principal_id=(
                str(row[19]) if len(row) > 19 and row[19] is not None else None
            ),
            verifier_principal_id=(
                str(row[20]) if len(row) > 20 and row[20] is not None else None
            ),
            policy_version=str(row[21]) if len(row) > 21 and row[21] is not None else None,
            verification_context_hash=ver_ctx_hash,
            consumed_at=str(row[23]) if len(row) > 23 and row[23] is not None else None,
            consumed_by_crossing_id=(
                str(row[24]) if len(row) > 24 and row[24] is not None else None
            ),
            consumed_by_claim_id=(
                str(row[25]) if len(row) > 25 and row[25] is not None else None
            ),
        )

    # --- 9. Causal Links and Trace (Phase 3) ---

    def record_causal_link(self, link: CausalLink) -> CausalLink:
        """Persist a typed causal link, validating that it does not introduce cycles."""
        existing_links = self.list_causal_links(limit=1000)
        edges: list[CausalTraceEdge] = []
        for el in existing_links:
            if el.relation in ("caused_by", "verifies", "derived_from", "part_of"):
                src, tgt = el.target_id, el.source_id
            else:
                src, tgt = el.source_id, el.target_id
            edges.append(
                CausalTraceEdge(
                    source_id=src,
                    target_id=tgt,
                    relation=el.relation,
                    edge_type="explicit",
                )
            )

        if link.relation in ("caused_by", "verifies", "derived_from", "part_of"):
            cand_src, cand_tgt = link.target_id, link.source_id
        else:
            cand_src, cand_tgt = link.source_id, link.target_id
        edges.append(
            CausalTraceEdge(
                source_id=cand_src,
                target_id=cand_tgt,
                relation=link.relation,
                edge_type="explicit",
            )
        )

        if detect_cycles(edges):
            raise CycleDetectedError(
                f"Causal link introduces a cycle between '{link.source_id}' and '{link.target_id}'"
            )

        conn = self._connect()
        try:
            conn.execute("BEGIN IMMEDIATE;")
            conn.execute(
                """
                INSERT OR REPLACE INTO causal_links (
                    link_id, link_version, source_id, source_type, relation,
                    target_id, target_type, created_at, metadata_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?);
                """,
                (
                    link.link_id,
                    link.link_version,
                    link.source_id,
                    link.source_type,
                    link.relation,
                    link.target_id,
                    link.target_type,
                    link.created_at,
                    json.dumps(link.metadata, ensure_ascii=False),
                ),
            )
            conn.execute("COMMIT;")
            return link
        except sqlite3.Error as exc:
            with contextlib.suppress(sqlite3.Error):
                conn.execute("ROLLBACK;")
            raise ReceiptError(f"Failed to record causal link: {exc}") from exc
        finally:
            conn.close()

    def get_causal_link(self, link_id: str) -> CausalLink | None:
        """Fetch a causal link by ID."""
        conn = self._connect()
        try:
            cur = conn.execute(
                """
                SELECT link_id, link_version, source_id, source_type, relation,
                       target_id, target_type, created_at, metadata_json
                FROM causal_links WHERE link_id = ?;
                """,
                (link_id,),
            )
            row = cur.fetchone()
            if row is None:
                return None
            return self._row_to_causal_link(row)
        except sqlite3.Error as exc:
            raise ReceiptError(f"Failed to fetch causal link: {exc}") from exc
        finally:
            conn.close()

    def list_causal_links(
        self,
        entity_id: str | None = None,
        *,
        limit: int = 100,
    ) -> list[CausalLink]:
        """List causal links, optionally filtered by source or target entity ID."""
        conn = self._connect()
        try:
            if entity_id is not None:
                cur = conn.execute(
                    """
                    SELECT link_id, link_version, source_id, source_type, relation,
                           target_id, target_type, created_at, metadata_json
                    FROM causal_links
                    WHERE source_id = ? OR target_id = ?
                    ORDER BY created_at ASC, rowid ASC LIMIT ?;
                    """,
                    (entity_id, entity_id, limit),
                )
            else:
                cur = conn.execute(
                    """
                    SELECT link_id, link_version, source_id, source_type, relation,
                           target_id, target_type, created_at, metadata_json
                    FROM causal_links
                    ORDER BY created_at ASC, rowid ASC LIMIT ?;
                    """,
                    (limit,),
                )
            rows = cur.fetchall()
            return [self._row_to_causal_link(row) for row in rows]
        except sqlite3.Error as exc:
            raise ReceiptError(f"Failed to list causal links: {exc}") from exc
        finally:
            conn.close()

    def delete_causal_link(self, link_id: str) -> bool:
        """Delete a causal link by ID. Returns True if deleted, False if not found."""
        conn = self._connect()
        try:
            conn.execute("BEGIN IMMEDIATE;")
            cur = conn.execute("DELETE FROM causal_links WHERE link_id = ?;", (link_id,))
            deleted = cur.rowcount > 0
            conn.execute("COMMIT;")
            return deleted
        except sqlite3.Error as exc:
            with contextlib.suppress(sqlite3.Error):
                conn.execute("ROLLBACK;")
            raise ReceiptError(f"Failed to delete causal link: {exc}") from exc
        finally:
            conn.close()

    def count_causal_links(self) -> int:
        """Return total number of causal links stored."""
        conn = self._connect()
        try:
            cur = conn.execute("SELECT COUNT(*) FROM causal_links;")
            row = cur.fetchone()
            return int(row[0]) if row else 0
        finally:
            conn.close()

    @staticmethod
    def _row_to_causal_link(row: tuple[Any, ...]) -> CausalLink:
        try:
            meta = json.loads(str(row[8])) if row[8] else {}
        except Exception:
            meta = {}
        return CausalLink(
            link_id=str(row[0]),
            link_version=str(row[1]),
            source_id=str(row[2]),
            source_type=row[3],
            relation=row[4],
            target_id=str(row[5]),
            target_type=row[6],
            created_at=str(row[7]),
            metadata=meta,
        )

    # --- 10. Task Handoffs and Cross-Agent Continuity (Phase 4) ---

    def record_handoff(self, handoff: TaskHandoffRecord) -> TaskHandoffRecord:
        """Persist a task handoff record."""
        conn = self._connect()
        try:
            conn.execute("BEGIN IMMEDIATE;")
            conn.execute(
                """
                INSERT OR REPLACE INTO task_handoffs (
                    handoff_id, handoff_version, task_id, status, current_step,
                    initiator_agent_id, assigned_agent_id, verifier_agent_id,
                    allowed_verbs_json, allowed_resources_json, prior_crossings_json,
                    prior_observations_json, assertions_json, contradictions_json,
                    created_at, expires_at, handoff_hash
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);
                """,
                (
                    handoff.handoff_id,
                    handoff.handoff_version,
                    handoff.task_id,
                    handoff.status,
                    handoff.current_step,
                    handoff.initiator_agent_id,
                    handoff.assigned_agent_id,
                    handoff.verifier_agent_id,
                    json.dumps(list(handoff.allowed_verbs), ensure_ascii=False),
                    json.dumps(list(handoff.allowed_resources), ensure_ascii=False),
                    json.dumps(list(handoff.prior_crossings), ensure_ascii=False),
                    json.dumps(list(handoff.prior_observations), ensure_ascii=False),
                    json.dumps(handoff.assertions, ensure_ascii=False),
                    json.dumps(list(handoff.contradictions), ensure_ascii=False),
                    handoff.created_at,
                    handoff.expires_at,
                    handoff.handoff_hash,
                ),
            )
            conn.execute("COMMIT;")
            return handoff
        except sqlite3.Error as exc:
            with contextlib.suppress(sqlite3.Error):
                conn.execute("ROLLBACK;")
            raise ReceiptError(f"Failed to record handoff: {exc}") from exc
        finally:
            conn.close()

    def get_handoff(self, handoff_id: str) -> TaskHandoffRecord | None:
        """Fetch a specific handoff by ID."""
        conn = self._connect()
        try:
            cur = conn.execute(
                """
                SELECT handoff_id, handoff_version, task_id, status, current_step,
                       initiator_agent_id, assigned_agent_id, verifier_agent_id,
                       allowed_verbs_json, allowed_resources_json, prior_crossings_json,
                       prior_observations_json, assertions_json, contradictions_json,
                       created_at, expires_at, handoff_hash
                FROM task_handoffs WHERE handoff_id = ?;
                """,
                (handoff_id,),
            )
            row = cur.fetchone()
            if row is None:
                return None
            return self._row_to_handoff(row)
        except sqlite3.Error as exc:
            raise ReceiptError(f"Failed to fetch handoff: {exc}") from exc
        finally:
            conn.close()

    def get_active_handoff_by_task(self, task_id: str) -> TaskHandoffRecord | None:
        """Fetch the active handoff for a task."""
        conn = self._connect()
        try:
            cur = conn.execute(
                """
                SELECT handoff_id, handoff_version, task_id, status, current_step,
                       initiator_agent_id, assigned_agent_id, verifier_agent_id,
                       allowed_verbs_json, allowed_resources_json, prior_crossings_json,
                       prior_observations_json, assertions_json, contradictions_json,
                       created_at, expires_at, handoff_hash
                FROM task_handoffs
                WHERE task_id = ? AND status = 'active'
                ORDER BY current_step DESC, rowid DESC LIMIT 1;
                """,
                (task_id,),
            )
            row = cur.fetchone()
            if row is None:
                return None
            return self._row_to_handoff(row)
        except sqlite3.Error as exc:
            raise ReceiptError(f"Failed to fetch active handoff: {exc}") from exc
        finally:
            conn.close()

    def list_handoffs(
        self,
        *,
        task_id: str | None = None,
        assigned_agent_id: str | None = None,
        status: str | None = None,
        limit: int = 50,
    ) -> list[TaskHandoffRecord]:
        """List task handoffs matching criteria."""
        conn = self._connect()
        try:
            query = [
                "SELECT handoff_id, handoff_version, task_id, status, current_step,",
                "initiator_agent_id, assigned_agent_id, verifier_agent_id,",
                "allowed_verbs_json, allowed_resources_json, prior_crossings_json,",
                "prior_observations_json, assertions_json, contradictions_json,",
                "created_at, expires_at, handoff_hash FROM task_handoffs WHERE 1=1",
            ]
            params: list[Any] = []
            if task_id is not None:
                query.append("AND task_id = ?")
                params.append(task_id)
            if assigned_agent_id is not None:
                query.append("AND assigned_agent_id = ?")
                params.append(assigned_agent_id)
            if status is not None:
                query.append("AND status = ?")
                params.append(status)
            query.append("ORDER BY created_at DESC, rowid DESC LIMIT ?;")
            params.append(limit)

            cur = conn.execute(" ".join(query), params)
            rows = cur.fetchall()
            return [self._row_to_handoff(row) for row in rows]
        except sqlite3.Error as exc:
            raise ReceiptError(f"Failed to list handoffs: {exc}") from exc
        finally:
            conn.close()

    def update_handoff_status(
        self,
        handoff_id: str,
        status: str,
        *,
        contradictions: tuple[str, ...] | list[str] | None = None,
    ) -> bool:
        """Update handoff status and optional contradiction notes."""
        conn = self._connect()
        try:
            conn.execute("BEGIN IMMEDIATE;")
            if contradictions is not None:
                cur = conn.execute(
                    """
                    UPDATE task_handoffs
                    SET status = ?, contradictions_json = ?
                    WHERE handoff_id = ?;
                    """,
                    (status, json.dumps(list(contradictions), ensure_ascii=False), handoff_id),
                )
            else:
                cur = conn.execute(
                    "UPDATE task_handoffs SET status = ? WHERE handoff_id = ?;",
                    (status, handoff_id),
                )
            updated = cur.rowcount > 0
            conn.execute("COMMIT;")
            return updated
        except sqlite3.Error as exc:
            with contextlib.suppress(sqlite3.Error):
                conn.execute("ROLLBACK;")
            raise ReceiptError(f"Failed to update handoff: {exc}") from exc
        finally:
            conn.close()

    def count_handoffs(self, *, task_id: str | None = None) -> int:
        """Return total count of handoffs, optionally for a specific task."""
        conn = self._connect()
        try:
            if task_id is not None:
                cur = conn.execute(
                    "SELECT COUNT(*) FROM task_handoffs WHERE task_id = ?;", (task_id,)
                )
            else:
                cur = conn.execute("SELECT COUNT(*) FROM task_handoffs;")
            row = cur.fetchone()
            return int(row[0]) if row else 0
        finally:
            conn.close()

    @staticmethod
    def _row_to_handoff(row: tuple[Any, ...]) -> TaskHandoffRecord:
        def _parse_list(raw: Any) -> tuple[str, ...]:
            try:
                res = json.loads(raw) if isinstance(raw, str) else list(raw)
                return tuple(str(x) for x in res)
            except Exception:
                return ()

        try:
            asserts = json.loads(row[12]) if isinstance(row[12], str) else dict(row[12])
        except Exception:
            asserts = {}

        return TaskHandoffRecord(
            handoff_id=str(row[0]),
            handoff_version=str(row[1]),
            task_id=str(row[2]),
            status=row[3],
            current_step=int(row[4]),
            initiator_agent_id=str(row[5]),
            assigned_agent_id=str(row[6]),
            verifier_agent_id=str(row[7]),
            allowed_verbs=_parse_list(row[8]),
            allowed_resources=_parse_list(row[9]),
            prior_crossings=_parse_list(row[10]),
            prior_observations=_parse_list(row[11]),
            assertions=asserts,
            contradictions=_parse_list(row[13]),
            created_at=str(row[14]),
            expires_at=str(row[15]) if row[15] is not None else None,
            handoff_hash=str(row[16]),
        )

    # --- 11. Evidence Records (Phase 5) ---

    def record_evidence(self, evidence: EvidenceRecord) -> EvidenceRecord:
        """Store an immutable evidence record."""
        conn = self._connect()
        try:
            conn.execute(
                """
                INSERT INTO evidence_records (
                    evidence_id, crossing_id, tier, trust_domain,
                    collector, observed_at, expires_at, details_json, evidence_hash
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?);
                """,
                (
                    evidence.evidence_id,
                    evidence.crossing_id,
                    evidence.tier.value,
                    evidence.trust_domain,
                    evidence.collector,
                    evidence.observed_at,
                    evidence.expires_at,
                    canonicalize_json(evidence.details),
                    evidence.evidence_hash,
                ),
            )
            return evidence
        except sqlite3.Error as exc:
            raise ReceiptError(f"Failed to record evidence: {exc}") from exc
        finally:
            conn.close()

    def get_evidence(self, evidence_id: str) -> EvidenceRecord | None:
        """Fetch an evidence record by its ID."""
        conn = self._connect()
        try:
            row = conn.execute(
                """
                SELECT evidence_id, crossing_id, tier, trust_domain,
                       collector, observed_at, expires_at, details_json, evidence_hash
                FROM evidence_records
                WHERE evidence_id = ? LIMIT 1;
                """,
                (evidence_id,),
            ).fetchone()
            if row is None:
                return None
            return EvidenceRecord(
                evidence_id=str(row[0]),
                crossing_id=str(row[1]),
                tier=EvidenceTier(str(row[2])),
                trust_domain=str(row[3]),
                collector=str(row[4]),
                observed_at=str(row[5]),
                expires_at=str(row[6]) if row[6] is not None else None,
                details=json.loads(str(row[7])),
                evidence_hash=str(row[8]),
            )
        except sqlite3.Error as exc:
            raise ReceiptError(f"Failed to fetch evidence: {exc}") from exc
        finally:
            conn.close()

    def list_evidence(
        self,
        *,
        crossing_id: str | None = None,
        tier: str | None = None,
        limit: int = 100,
        offset: int = 0,
    ) -> list[EvidenceRecord]:
        """List evidence records filtered by crossing_id and/or tier."""
        conditions: list[str] = []
        params: list[Any] = []
        if crossing_id is not None:
            conditions.append("crossing_id = ?")
            params.append(crossing_id)
        if tier is not None:
            conditions.append("tier = ?")
            params.append(tier)
        where_clause = f"WHERE {' AND '.join(conditions)}" if conditions else ""
        sql = f"""
            SELECT evidence_id, crossing_id, tier, trust_domain,
                   collector, observed_at, expires_at, details_json, evidence_hash
            FROM evidence_records
            {where_clause}
            ORDER BY observed_at DESC, evidence_id DESC
            LIMIT ? OFFSET ?;
        """  # noqa: S608
        params.extend([max(1, limit), max(0, offset)])
        conn = self._connect()
        try:
            rows = conn.execute(sql, params).fetchall()
            return [
                EvidenceRecord(
                    evidence_id=str(r[0]),
                    crossing_id=str(r[1]),
                    tier=EvidenceTier(str(r[2])),
                    trust_domain=str(r[3]),
                    collector=str(r[4]),
                    observed_at=str(r[5]),
                    expires_at=str(r[6]) if r[6] is not None else None,
                    details=json.loads(str(r[7])),
                    evidence_hash=str(r[8]),
                )
                for r in rows
            ]
        except sqlite3.Error as exc:
            raise ReceiptError(f"Failed to list evidence records: {exc}") from exc
        finally:
            conn.close()

    def count_evidence(self, *, crossing_id: str | None = None) -> int:
        """Return total number of stored evidence records, optionally filtered by crossing."""
        conn = self._connect()
        try:
            if crossing_id is not None:
                cur = conn.execute(
                    "SELECT COUNT(*) FROM evidence_records WHERE crossing_id = ?;", (crossing_id,)
                )
            else:
                cur = conn.execute("SELECT COUNT(*) FROM evidence_records;")
            row = cur.fetchone()
            return int(row[0]) if row else 0
        except sqlite3.Error as exc:
            raise ReceiptError(f"Failed to count evidence records: {exc}") from exc
        finally:
            conn.close()

    # --- 12. Persistent Session State (Budgets & Taint) ---

    def get_session_usage(self, session_id: str) -> dict[str, int]:
        """Fetch persisted cumulative session usage."""
        conn = self._connect()
        try:
            row = conn.execute(
                """
                SELECT actions_count, external_calls_count, write_bytes_count
                FROM session_budgets
                WHERE session_id = ? LIMIT 1;
                """,
                (session_id,),
            ).fetchone()
            if row is None:
                return {"actions_count": 0, "external_calls_count": 0, "write_bytes_count": 0}
            return {
                "actions_count": int(row[0]),
                "external_calls_count": int(row[1]),
                "write_bytes_count": int(row[2]),
            }
        except sqlite3.Error as exc:
            raise ReceiptError(f"Failed to fetch session usage: {exc}") from exc
        finally:
            conn.close()

    def record_session_usage(
        self,
        session_id: str,
        *,
        delta_actions: int = 0,
        delta_external: int = 0,
        delta_bytes: int = 0,
    ) -> dict[str, int]:
        """Atomically increment and persist cumulative session usage."""
        now_ts = utc_now_iso()
        conn = self._connect()
        try:
            conn.execute("BEGIN IMMEDIATE;")
            row = conn.execute(
                """
                SELECT actions_count, external_calls_count, write_bytes_count
                FROM session_budgets
                WHERE session_id = ? LIMIT 1;
                """,
                (session_id,),
            ).fetchone()
            if row is None:
                new_actions = delta_actions
                new_external = delta_external
                new_bytes = delta_bytes
                conn.execute(
                    """
                    INSERT INTO session_budgets (
                        session_id, actions_count, external_calls_count,
                        write_bytes_count, updated_at
                    ) VALUES (?, ?, ?, ?, ?);
                    """,
                    (session_id, new_actions, new_external, new_bytes, now_ts),
                )
            else:
                new_actions = int(row[0]) + delta_actions
                new_external = int(row[1]) + delta_external
                new_bytes = int(row[2]) + delta_bytes
                conn.execute(
                    """
                    UPDATE session_budgets
                    SET actions_count = ?, external_calls_count = ?,
                        write_bytes_count = ?, updated_at = ?
                    WHERE session_id = ?;
                    """,
                    (new_actions, new_external, new_bytes, now_ts, session_id),
                )
            conn.execute("COMMIT;")
            return {
                "actions_count": new_actions,
                "external_calls_count": new_external,
                "write_bytes_count": new_bytes,
            }
        except sqlite3.Error as exc:
            with contextlib.suppress(sqlite3.Error):
                conn.execute("ROLLBACK;")
            raise ReceiptError(f"Failed to record session usage: {exc}") from exc
        finally:
            conn.close()

    def set_session_taint(self, session_id: str, taint_level: str) -> None:
        """Persist taint status for a session."""
        if taint_level not in ("trusted", "untrusted", "unknown"):
            raise ReceiptError(f"Invalid taint level: {taint_level!r}")
        now_ts = utc_now_iso()
        conn = self._connect()
        try:
            conn.execute(
                """
                INSERT INTO session_taints (session_id, taint_level, updated_at)
                VALUES (?, ?, ?)
                ON CONFLICT(session_id) DO UPDATE SET
                    taint_level = excluded.taint_level,
                    updated_at = excluded.updated_at;
                """,
                (session_id, taint_level, now_ts),
            )
        except sqlite3.Error as exc:
            raise ReceiptError(f"Failed to set session taint: {exc}") from exc
        finally:
            conn.close()

    def get_session_taint(self, session_id: str) -> str | None:
        """Fetch persisted taint status for a session."""
        conn = self._connect()
        try:
            row = conn.execute(
                "SELECT taint_level FROM session_taints WHERE session_id = ? LIMIT 1;",
                (session_id,),
            ).fetchone()
            return str(row[0]) if row else None
        except sqlite3.Error as exc:
            raise ReceiptError(f"Failed to get session taint: {exc}") from exc
        finally:
            conn.close()

    def list_session_taints(self) -> dict[str, str]:
        """Return all persisted session taints."""
        conn = self._connect()
        try:
            rows = conn.execute("SELECT session_id, taint_level FROM session_taints;").fetchall()
            return {str(r[0]): str(r[1]) for r in rows}
        except sqlite3.Error as exc:
            raise ReceiptError(f"Failed to list session taints: {exc}") from exc
        finally:
            conn.close()

    def get_principal_usage(self, principal_id: str) -> dict[str, int]:
        """Fetch persisted cumulative usage for a principal across all sessions."""
        conn = self._connect()
        try:
            row = conn.execute(
                """
                SELECT actions_count, external_calls_count, write_bytes_count
                FROM principal_budgets
                WHERE principal_id = ? LIMIT 1;
                """,
                (principal_id,),
            ).fetchone()
            if row is None:
                return {"actions_count": 0, "external_calls_count": 0, "write_bytes_count": 0}
            return {
                "actions_count": int(row[0]),
                "external_calls_count": int(row[1]),
                "write_bytes_count": int(row[2]),
            }
        except sqlite3.Error as exc:
            raise ReceiptError(f"Failed to fetch principal usage: {exc}") from exc
        finally:
            conn.close()

    def record_budget_usage(
        self,
        session_id: str,
        principal_id: str | None = None,
        *,
        delta_actions: int = 0,
        delta_external: int = 0,
        delta_bytes: int = 0,
    ) -> dict[str, Any]:
        """Atomically record budget usage for session and principal in a single transaction."""
        now_ts = utc_now_iso()
        conn = self._connect()
        try:
            conn.execute("BEGIN IMMEDIATE;")
            # 1. Update session_budgets
            row_s = conn.execute(
                """
                SELECT actions_count, external_calls_count, write_bytes_count
                FROM session_budgets
                WHERE session_id = ? LIMIT 1;
                """,
                (session_id,),
            ).fetchone()
            if row_s is None:
                s_actions = delta_actions
                s_external = delta_external
                s_bytes = delta_bytes
                conn.execute(
                    """
                    INSERT INTO session_budgets (
                        session_id, actions_count, external_calls_count,
                        write_bytes_count, updated_at
                    ) VALUES (?, ?, ?, ?, ?);
                    """,
                    (session_id, s_actions, s_external, s_bytes, now_ts),
                )
            else:
                s_actions = int(row_s[0]) + delta_actions
                s_external = int(row_s[1]) + delta_external
                s_bytes = int(row_s[2]) + delta_bytes
                conn.execute(
                    """
                    UPDATE session_budgets
                    SET actions_count = ?, external_calls_count = ?,
                        write_bytes_count = ?, updated_at = ?
                    WHERE session_id = ?;
                    """,
                    (s_actions, s_external, s_bytes, now_ts, session_id),
                )

            # 2. Update principal_budgets if principal_id provided
            p_usage: dict[str, int] = {}
            if principal_id:
                clean_p = principal_id.strip()
                row_p = conn.execute(
                    """
                    SELECT actions_count, external_calls_count, write_bytes_count
                    FROM principal_budgets
                    WHERE principal_id = ? LIMIT 1;
                    """,
                    (clean_p,),
                ).fetchone()
                if row_p is None:
                    p_actions = delta_actions
                    p_external = delta_external
                    p_bytes = delta_bytes
                    conn.execute(
                        """
                        INSERT INTO principal_budgets (
                            principal_id, actions_count, external_calls_count,
                            write_bytes_count, updated_at
                        ) VALUES (?, ?, ?, ?, ?);
                        """,
                        (clean_p, p_actions, p_external, p_bytes, now_ts),
                    )
                else:
                    p_actions = int(row_p[0]) + delta_actions
                    p_external = int(row_p[1]) + delta_external
                    p_bytes = int(row_p[2]) + delta_bytes
                    conn.execute(
                        """
                        UPDATE principal_budgets
                        SET actions_count = ?, external_calls_count = ?,
                            write_bytes_count = ?, updated_at = ?
                        WHERE principal_id = ?;
                        """,
                        (p_actions, p_external, p_bytes, now_ts, clean_p),
                    )
                p_usage = {
                    "actions_count": p_actions,
                    "external_calls_count": p_external,
                    "write_bytes_count": p_bytes,
                }

            conn.execute("COMMIT;")
            return {
                "session": {
                    "actions_count": s_actions,
                    "external_calls_count": s_external,
                    "write_bytes_count": s_bytes,
                },
                "principal": p_usage,
            }
        except sqlite3.Error as exc:
            with contextlib.suppress(sqlite3.Error):
                conn.execute("ROLLBACK;")
            raise ReceiptError(f"Failed to record budget usage: {exc}") from exc
        finally:
            conn.close()

    def set_principal_taint(self, principal_id: str, taint_level: str) -> None:
        """Persist taint status for a principal."""
        if taint_level not in ("trusted", "untrusted", "unknown"):
            raise ReceiptError(f"Invalid taint level: {taint_level!r}")
        now_ts = utc_now_iso()
        clean_p = principal_id.strip()
        conn = self._connect()
        try:
            conn.execute(
                """
                INSERT INTO principal_taints (principal_id, taint_level, updated_at)
                VALUES (?, ?, ?)
                ON CONFLICT(principal_id) DO UPDATE SET
                    taint_level = excluded.taint_level,
                    updated_at = excluded.updated_at;
                """,
                (clean_p, taint_level, now_ts),
            )
        except sqlite3.Error as exc:
            raise ReceiptError(f"Failed to set principal taint: {exc}") from exc
        finally:
            conn.close()

    def get_principal_taint(self, principal_id: str) -> str | None:
        """Fetch persisted taint status for a principal."""
        clean_p = principal_id.strip()
        conn = self._connect()
        try:
            row = conn.execute(
                "SELECT taint_level FROM principal_taints WHERE principal_id = ? LIMIT 1;",
                (clean_p,),
            ).fetchone()
            return str(row[0]) if row else None
        except sqlite3.Error as exc:
            raise ReceiptError(f"Failed to get principal taint: {exc}") from exc
        finally:
            conn.close()

    def clear_taint(
        self,
        *,
        session_id: str | None = None,
        principal_id: str | None = None,
    ) -> None:
        """Explicitly clear taint for a session and/or principal (operator operation)."""
        now_ts = utc_now_iso()
        conn = self._connect()
        try:
            conn.execute("BEGIN IMMEDIATE;")
            if session_id:
                conn.execute(
                    """
                    INSERT INTO session_taints (session_id, taint_level, updated_at)
                    VALUES (?, 'trusted', ?)
                    ON CONFLICT(session_id) DO UPDATE SET
                        taint_level = 'trusted',
                        updated_at = excluded.updated_at;
                    """,
                    (session_id, now_ts),
                )
            if principal_id:
                conn.execute(
                    """
                    INSERT INTO principal_taints (principal_id, taint_level, updated_at)
                    VALUES (?, 'trusted', ?)
                    ON CONFLICT(principal_id) DO UPDATE SET
                        taint_level = 'trusted',
                        updated_at = excluded.updated_at;
                    """,
                    (principal_id.strip(), now_ts),
                )
            conn.execute("COMMIT;")
        except sqlite3.Error as exc:
            with contextlib.suppress(sqlite3.Error):
                conn.execute("ROLLBACK;")
            raise ReceiptError(f"Failed to clear taint: {exc}") from exc
        finally:
            conn.close()

    # --- Session Management ---

    def create_session(
        self,
        session_id: str,
        principal_id: str,
        trust_domain: str = "default",
        policy_version: str = "1",
        ttl_seconds: float = 3600.0,
        metadata: dict[str, Any] | None = None,
        tenant_id: str = "default",
    ) -> SessionRecord:
        """Create and persist a server-issued session bound to an authenticated principal."""
        eff_tenant = tenant_id.strip() if tenant_id and tenant_id.strip() else "default"
        now = time.time()
        expires_at = now + ttl_seconds
        meta = metadata or {}
        meta_json = canonicalize_json(meta)
        clean_sid = session_id.strip()
        clean_pid = principal_id.strip()

        conn = self._connect()
        try:
            conn.execute("BEGIN IMMEDIATE;")
            conn.execute(
                """
                INSERT INTO sessions (
                    session_id, principal_id, trust_domain, policy_version,
                    created_at, expires_at, status, metadata_json, tenant_id
                ) VALUES (?, ?, ?, ?, ?, ?, 'active', ?, ?);
                """,
                (
                    clean_sid,
                    clean_pid,
                    trust_domain,
                    policy_version,
                    now,
                    expires_at,
                    meta_json,
                    eff_tenant,
                ),
            )
            conn.execute("COMMIT;")
            return SessionRecord(
                session_id=clean_sid,
                principal_id=clean_pid,
                trust_domain=trust_domain,
                policy_version=policy_version,
                created_at=now,
                expires_at=expires_at,
                status="active",
                metadata=meta,
                tenant_id=eff_tenant,
            )
        except sqlite3.IntegrityError as exc:
            with contextlib.suppress(sqlite3.Error):
                conn.execute("ROLLBACK;")
            raise ReceiptError(f"Session '{clean_sid}' already exists") from exc
        except sqlite3.Error as exc:
            with contextlib.suppress(sqlite3.Error):
                conn.execute("ROLLBACK;")
            raise ReceiptError(f"Failed to create session: {exc}") from exc
        finally:
            conn.close()

    def get_session(
        self, session_id: str, *, tenant_id: str | None = None
    ) -> SessionRecord | None:
        """Fetch session record by session_id (optionally tenant-scoped), evaluating expiration."""
        clean_sid = session_id.strip()
        conn = self._connect()
        try:
            if tenant_id is not None:
                row = conn.execute(
                    """
                    SELECT session_id, principal_id, trust_domain, policy_version,
                           created_at, expires_at, status, metadata_json, tenant_id
                    FROM sessions
                    WHERE session_id = ? AND tenant_id = ? LIMIT 1;
                    """,
                    (clean_sid, tenant_id),
                ).fetchone()
            else:
                row = conn.execute(
                    """
                    SELECT session_id, principal_id, trust_domain, policy_version,
                           created_at, expires_at, status, metadata_json, tenant_id
                    FROM sessions
                    WHERE session_id = ? LIMIT 1;
                    """,
                    (clean_sid,),
                ).fetchone()
            if row is None:
                return None
            status = str(row[6])
            expires_at = float(row[5])
            if status == "active" and time.time() > expires_at:
                status = "expired"
                with contextlib.suppress(sqlite3.Error):
                    conn.execute(
                        "UPDATE sessions SET status = 'expired' WHERE session_id = ?;",
                        (clean_sid,),
                    )
            return SessionRecord(
                session_id=str(row[0]),
                principal_id=str(row[1]),
                trust_domain=str(row[2]),
                policy_version=str(row[3]),
                created_at=float(row[4]),
                expires_at=expires_at,
                status=status,
                metadata=json.loads(row[7]),
                tenant_id=str(row[8]) if len(row) > 8 and row[8] is not None else "default",
            )
        except sqlite3.Error as exc:
            raise ReceiptError(f"Failed to get session: {exc}") from exc
        finally:
            conn.close()

    def list_sessions(
        self,
        *,
        principal_id: str | None = None,
        status: str | None = None,
        limit: int = 100,
        offset: int = 0,
        tenant_id: str | None = None,
    ) -> list[SessionRecord]:
        """List sessions optionally filtered by principal, status, or tenant."""
        conn = self._connect()
        try:
            clauses = []
            params: list[Any] = []
            if tenant_id is not None:
                clauses.append("tenant_id = ?")
                params.append(tenant_id)
            if principal_id:
                clauses.append("principal_id = ?")
                params.append(principal_id.strip())
            if status:
                clauses.append("status = ?")
                params.append(status.strip())
            where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
            query = f"""
                SELECT session_id, principal_id, trust_domain, policy_version,
                       created_at, expires_at, status, metadata_json, tenant_id
                FROM sessions {where}
                ORDER BY created_at DESC LIMIT ? OFFSET ?;
            """  # noqa: S608
            params.extend([limit, max(0, offset)])
            rows = conn.execute(query, params).fetchall()
            now = time.time()
            records: list[SessionRecord] = []
            for r in rows:
                st = str(r[6])
                exp = float(r[5])
                if st == "active" and now > exp:
                    st = "expired"
                records.append(
                    SessionRecord(
                        session_id=str(r[0]),
                        principal_id=str(r[1]),
                        trust_domain=str(r[2]),
                        policy_version=str(r[3]),
                        created_at=float(r[4]),
                        expires_at=exp,
                        status=st,
                        metadata=json.loads(r[7]),
                        tenant_id=str(r[8]) if len(r) > 8 and r[8] is not None else "default",
                    )
                )
            return records
        except sqlite3.Error as exc:
            raise ReceiptError(f"Failed to list sessions: {exc}") from exc
        finally:
            conn.close()

    def revoke_session(self, session_id: str, *, tenant_id: str | None = None) -> bool:
        """Revoke a session immediately (optionally tenant-scoped)."""
        clean_sid = session_id.strip()
        conn = self._connect()
        try:
            if tenant_id is not None:
                cur = conn.execute(
                    "UPDATE sessions SET status = 'revoked' "
                    "WHERE session_id = ? AND tenant_id = ? AND status = 'active';",
                    (clean_sid, tenant_id),
                )
            else:
                cur = conn.execute(
                    "UPDATE sessions SET status = 'revoked' "
                    "WHERE session_id = ? AND status = 'active';",
                    (clean_sid,),
                )
            return cur.rowcount > 0
        except sqlite3.Error as exc:
            raise ReceiptError(f"Failed to revoke session: {exc}") from exc
        finally:
            conn.close()

    def cleanup_expired_sessions(self) -> int:
        """Mark all expired sessions as expired in database."""
        now = time.time()
        conn = self._connect()
        try:
            cur = conn.execute(
                "UPDATE sessions SET status = 'expired' "
                "WHERE status = 'active' AND expires_at < ?;",
                (now,),
            )
            return cur.rowcount
        except sqlite3.Error as exc:
            raise ReceiptError(f"Failed to cleanup expired sessions: {exc}") from exc
        finally:
            conn.close()

    def _row_to_lease(self, row: tuple[Any, ...]) -> ResourceLease:
        return ResourceLease(
            lease_id=str(row[0]),
            lease_version=str(row[1]),
            resource=str(row[2]),
            owner_agent_id=str(row[3]),
            session_id=str(row[4]),
            mode=row[5],
            status=row[6],
            acquired_at=str(row[7]),
            expires_at=str(row[8]),
            metadata=json.loads(row[9]),
            lease_hash=str(row[10]),
        )

    def find_resource_conflict(
        self,
        resource: str,
        agent_id: str,
        mode: str = "exclusive",
        now: float | None = None,
    ) -> ResourceLease | None:
        """Check if an active unexpired lease conflicts with the requested resource and mode."""
        curr_time = now if now is not None else time.time()
        now_iso = utc_lease_iso(curr_time)
        conn = self._connect()
        try:
            rows = conn.execute(
                """
                SELECT lease_id, lease_version, resource, owner_agent_id,
                       session_id, mode, status, acquired_at, expires_at,
                       metadata_json, lease_hash
                FROM resource_leases
                WHERE status = 'active' AND expires_at > ?;
                """,
                (now_iso,),
            ).fetchall()
            for r in rows:
                lease = self._row_to_lease(r)
                if lease.owner_agent_id == agent_id:
                    continue  # Self-held lease is not a conflict
                if lease.matches_resource(resource) and (
                    mode == "exclusive" or lease.mode == "exclusive"
                ):
                    return lease
            return None
        except sqlite3.Error as exc:
            raise ReceiptError(f"Failed to check resource conflict: {exc}") from exc
        finally:
            conn.close()

    def acquire_lease(
        self,
        lease: ResourceLease,
        now: float | None = None,
        *,
        tenant_id: str = "default",
    ) -> ResourceLease:
        """Atomically acquire a resource lease, rejecting if a conflict exists."""
        eff_tenant = tenant_id.strip() if tenant_id and tenant_id.strip() else "default"
        curr_time = now if now is not None else time.time()
        now_iso = utc_lease_iso(curr_time)
        conn = self._connect()
        try:
            conn.execute("BEGIN IMMEDIATE;")
            rows = conn.execute(
                """
                SELECT lease_id, lease_version, resource, owner_agent_id,
                       session_id, mode, status, acquired_at, expires_at,
                       metadata_json, lease_hash
                FROM resource_leases
                WHERE status = 'active' AND expires_at > ?;
                """,
                (now_iso,),
            ).fetchall()
            for r in rows:
                existing = self._row_to_lease(r)
                overlaps = existing.matches_resource(lease.resource) or lease.matches_resource(
                    existing.resource
                )
                if (
                    existing.owner_agent_id != lease.owner_agent_id
                    and overlaps
                    and (lease.mode == "exclusive" or existing.mode == "exclusive")
                ):
                    conn.execute("ROLLBACK;")
                    raise ResourceConflictError(
                        f"Resource '{lease.resource}' conflicts with active lease "
                        f"'{existing.lease_id}' held by agent '{existing.owner_agent_id}' "
                        f"until {existing.expires_at}"
                    )

            conn.execute(
                """
                INSERT INTO resource_leases (
                    lease_id, lease_version, resource, owner_agent_id,
                    session_id, mode, status, acquired_at, expires_at,
                    metadata_json, lease_hash, tenant_id
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);
                """,
                (
                    lease.lease_id,
                    lease.lease_version,
                    lease.resource,
                    lease.owner_agent_id,
                    lease.session_id,
                    lease.mode,
                    lease.status,
                    lease.acquired_at,
                    lease.expires_at,
                    json.dumps(lease.metadata),
                    lease.lease_hash,
                    eff_tenant,
                ),
            )
            conn.execute("COMMIT;")
            return lease
        except (ResourceConflictError, ReceiptError):
            raise
        except sqlite3.Error as exc:
            with contextlib.suppress(sqlite3.Error):
                conn.execute("ROLLBACK;")
            raise ReceiptError(f"Failed to acquire resource lease: {exc}") from exc
        finally:
            conn.close()

    def release_lease(
        self,
        lease_id: str,
        owner_agent_id: str | None = None,
        *,
        tenant_id: str | None = None,
    ) -> bool:
        """Release an active lease. Returns True if released, False if not found/unauthorized."""
        if owner_agent_id is None or not str(owner_agent_id).strip():
            return False

        conn = self._connect()
        try:
            conn.execute("BEGIN IMMEDIATE;")
            if tenant_id is not None:
                row = conn.execute(
                    "SELECT owner_agent_id, status FROM resource_leases "
                    "WHERE lease_id = ? AND tenant_id = ?;",
                    (lease_id, tenant_id),
                ).fetchone()
            else:
                row = conn.execute(
                    "SELECT owner_agent_id, status FROM resource_leases WHERE lease_id = ?;",
                    (lease_id,),
                ).fetchone()
            if not row:
                conn.execute("ROLLBACK;")
                return False
            if str(row[0]) != str(owner_agent_id):
                conn.execute("ROLLBACK;")
                return False
            conn.execute(
                "UPDATE resource_leases SET status = 'released' WHERE lease_id = ?;",
                (lease_id,),
            )
            conn.execute("COMMIT;")
            return True
        except sqlite3.Error as exc:
            with contextlib.suppress(sqlite3.Error):
                conn.execute("ROLLBACK;")
            raise ReceiptError(f"Failed to release lease: {exc}") from exc
        finally:
            conn.close()

    def get_lease(
        self, lease_id: str, *, tenant_id: str | None = None
    ) -> ResourceLease | None:
        """Fetch a resource lease by ID (optionally tenant-scoped)."""
        conn = self._connect()
        try:
            if tenant_id is not None:
                row = conn.execute(
                    """
                    SELECT lease_id, lease_version, resource, owner_agent_id,
                           session_id, mode, status, acquired_at, expires_at,
                           metadata_json, lease_hash
                    FROM resource_leases
                    WHERE lease_id = ? AND tenant_id = ?;
                    """,
                    (lease_id, tenant_id),
                ).fetchone()
            else:
                row = conn.execute(
                    """
                    SELECT lease_id, lease_version, resource, owner_agent_id,
                           session_id, mode, status, acquired_at, expires_at,
                           metadata_json, lease_hash
                    FROM resource_leases
                    WHERE lease_id = ?;
                    """,
                    (lease_id,),
                ).fetchone()
            return self._row_to_lease(row) if row else None
        except sqlite3.Error as exc:
            raise ReceiptError(f"Failed to get lease: {exc}") from exc
        finally:
            conn.close()

    def list_leases(
        self,
        *,
        resource: str | None = None,
        owner_agent_id: str | None = None,
        status: str | None = None,
        limit: int = 50,
        offset: int = 0,
        tenant_id: str | None = None,
    ) -> list[ResourceLease]:
        """List resource leases with optional filtering."""
        conditions: list[str] = []
        params: list[Any] = []
        if tenant_id is not None:
            conditions.append("tenant_id = ?")
            params.append(tenant_id)
        if resource is not None:
            conditions.append("resource = ?")
            params.append(resource)
        if owner_agent_id is not None:
            conditions.append("owner_agent_id = ?")
            params.append(owner_agent_id)
        if status is not None:
            conditions.append("status = ?")
            params.append(status)
        where_clause = f"WHERE {' AND '.join(conditions)}" if conditions else ""
        sql = f"""
            SELECT lease_id, lease_version, resource, owner_agent_id,
                   session_id, mode, status, acquired_at, expires_at,
                   metadata_json, lease_hash
            FROM resource_leases
            {where_clause}
            ORDER BY acquired_at DESC, lease_id DESC
            LIMIT ? OFFSET ?;
        """  # noqa: S608
        params.extend([max(1, limit), max(0, offset)])
        conn = self._connect()
        try:
            rows = conn.execute(sql, params).fetchall()
            return [self._row_to_lease(r) for r in rows]
        except sqlite3.Error as exc:
            raise ReceiptError(f"Failed to list leases: {exc}") from exc
        finally:
            conn.close()

    def count_leases(self, status: str | None = None) -> int:
        """Count total leases matching status."""
        conn = self._connect()
        try:
            if status is not None:
                row = conn.execute(
                    "SELECT COUNT(*) FROM resource_leases WHERE status = ?;",
                    (status,),
                ).fetchone()
            else:
                row = conn.execute("SELECT COUNT(*) FROM resource_leases;").fetchone()
            return int(row[0]) if row else 0
        except sqlite3.Error as exc:
            raise ReceiptError(f"Failed to count leases: {exc}") from exc
        finally:
            conn.close()

    def record_warrant_issuance(self, warrant: Warrant) -> None:
        """Transactionally register warrant issuance in durable store."""
        now_ts = utc_now_iso()
        conn = self._connect()
        try:
            conn.execute("BEGIN IMMEDIATE;")
            conn.execute(
                """
                INSERT INTO warrant_usages (
                    warrant_id, issuer, holder, max_uses, consumed_uses,
                    expires_at, created_at, updated_at
                ) VALUES (?, ?, ?, ?, 0, ?, ?, ?)
                ON CONFLICT(warrant_id) DO NOTHING;
                """,
                (
                    warrant.warrant_id,
                    warrant.issuer,
                    warrant.holder,
                    warrant.max_uses,
                    warrant.expires_at,
                    now_ts,
                    now_ts,
                ),
            )
            conn.execute("COMMIT;")
        except sqlite3.Error as exc:
            with contextlib.suppress(sqlite3.Error):
                conn.execute("ROLLBACK;")
            raise ReceiptError(f"Failed to record warrant issuance: {exc}") from exc
        finally:
            conn.close()

    def record_warrant_use(self, warrant: Warrant) -> int:
        """Atomically increment and persist consumed uses for a warrant in SQLite.

        Acquires an immediate exclusive write lock on the database (BEGIN IMMEDIATE),
        evaluates current usage against max_uses, and increments atomically.
        Raises WarrantError if max_uses has been reached or exceeded.
        """
        now_ts = utc_now_iso()
        conn = self._connect()
        try:
            for attempt in range(10):
                try:
                    conn.execute("BEGIN IMMEDIATE;")
                    break
                except sqlite3.OperationalError as exc:
                    if "locked" in str(exc).lower() and attempt < 9:
                        time.sleep(0.01 * (attempt + 1))
                        continue
                    raise

            row = conn.execute(
                """
                SELECT consumed_uses, max_uses
                FROM warrant_usages
                WHERE warrant_id = ? LIMIT 1;
                """,
                (warrant.warrant_id,),
            ).fetchone()

            current_uses = int(row[0]) if row is not None else 0
            limit = int(row[1]) if row is not None and row[1] is not None else warrant.max_uses

            if limit is not None and current_uses >= limit:
                conn.execute("ROLLBACK;")
                from actentra_core.warrants import WarrantError

                raise WarrantError(f"Warrant '{warrant.warrant_id}' max uses ({limit}) exceeded")

            new_uses = current_uses + 1
            if row is None:
                conn.execute(
                    """
                    INSERT INTO warrant_usages (
                        warrant_id, issuer, holder, max_uses, consumed_uses,
                        expires_at, created_at, updated_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?);
                    """,
                    (
                        warrant.warrant_id,
                        warrant.issuer,
                        warrant.holder,
                        warrant.max_uses,
                        new_uses,
                        warrant.expires_at,
                        now_ts,
                        now_ts,
                    ),
                )
            else:
                conn.execute(
                    """
                    UPDATE warrant_usages
                    SET consumed_uses = ?, updated_at = ?
                    WHERE warrant_id = ?;
                    """,
                    (new_uses, now_ts, warrant.warrant_id),
                )
            conn.execute("COMMIT;")
            return new_uses
        except sqlite3.Error as exc:
            with contextlib.suppress(sqlite3.Error):
                conn.execute("ROLLBACK;")
            raise ReceiptError(f"Failed to record warrant usage: {exc}") from exc
        finally:
            conn.close()

    def get_warrant_usage(self, warrant_id: str) -> dict[str, Any] | None:
        """Fetch durable usage record for a warrant."""
        conn = self._connect()
        try:
            row = conn.execute(
                """
                SELECT warrant_id, issuer, holder, max_uses, consumed_uses,
                       expires_at, created_at, updated_at
                FROM warrant_usages
                WHERE warrant_id = ? LIMIT 1;
                """,
                (warrant_id,),
            ).fetchone()
            if row is None:
                return None
            return {
                "warrant_id": str(row[0]),
                "issuer": str(row[1]),
                "holder": str(row[2]),
                "max_uses": int(row[3]) if row[3] is not None else None,
                "consumed_uses": int(row[4]),
                "expires_at": str(row[5]),
                "created_at": str(row[6]),
                "updated_at": str(row[7]),
            }
        except sqlite3.Error as exc:
            raise ReceiptError(f"Failed to fetch warrant usage: {exc}") from exc
        finally:
            conn.close()

    def get_warrant_remaining_uses(self, warrant: Warrant) -> int | None:
        """Return remaining allowed uses for a warrant, or None if unlimited."""
        if warrant.max_uses is None:
            return None
        conn = self._connect()
        try:
            row = conn.execute(
                "SELECT consumed_uses, max_uses FROM warrant_usages WHERE warrant_id = ? LIMIT 1;",
                (warrant.warrant_id,),
            ).fetchone()
            if row is None:
                return warrant.max_uses
            consumed = int(row[0])
            limit = int(row[1]) if row[1] is not None else warrant.max_uses
            return max(0, limit - consumed)
        except sqlite3.Error as exc:
            raise ReceiptError(f"Failed to fetch remaining warrant uses: {exc}") from exc
        finally:
            conn.close()

    # --- 13. Execution Claims (Phase 7 / Finding 5) ---

    def issue_execution_claim(
        self,
        *,
        crossing_id: str,
        executor_principal_id: str,
        session_id: str,
        canonical_hash: str,
        ttl_seconds: float = 300.0,
        approval_or_warrant_id: str | None = None,
        result_digest: str | None = None,
        evidence_id: str | None = None,
        verification_status: str = "unverified",
        context_hash: str | None = None,
    ) -> ExecutionClaim:
        """Atomically issue a one-time execution claim for an allowed crossing."""
        now = time.time()
        now_iso = utc_now_iso()
        exp_ts = now + ttl_seconds
        claim_id = generate_claim_id()
        claim_hash = compute_claim_hash(
            claim_id=claim_id,
            crossing_id=crossing_id,
            executor_principal_id=executor_principal_id,
            session_id=session_id,
            canonical_hash=canonical_hash,
            issued_at=now_iso,
            expires_at=exp_ts,
            approval_or_warrant_id=approval_or_warrant_id,
            result_digest=result_digest,
            evidence_id=evidence_id,
            verification_status=verification_status,
            context_hash=context_hash,
        )

        conn = self._connect()
        try:
            conn.execute("BEGIN IMMEDIATE;")
            # Check if active unexpired claim already exists
            existing = conn.execute(
                """
                SELECT claim_id, expires_at FROM execution_claims
                WHERE crossing_id = ? AND status = 'issued';
                """,
                (crossing_id,),
            ).fetchall()
            for row in existing:
                if float(row[1]) > now:
                    raise ExecutionClaimError(
                        f"Active execution claim '{row[0]}' already exists "
                        f"for crossing '{crossing_id}'"
                    )

            conn.execute(
                """
                INSERT INTO execution_claims (
                    claim_id, crossing_id, executor_principal_id, session_id,
                    canonical_hash, status, issued_at, expires_at, consumed_at,
                    approval_or_warrant_id, result_digest, evidence_id,
                    verification_status, context_hash, claim_hash
                ) VALUES (?, ?, ?, ?, ?, 'issued', ?, ?, NULL, ?, ?, ?, ?, ?, ?);
                """,
                (
                    claim_id,
                    crossing_id,
                    executor_principal_id,
                    session_id,
                    canonical_hash,
                    now_iso,
                    exp_ts,
                    approval_or_warrant_id,
                    result_digest,
                    evidence_id,
                    verification_status,
                    context_hash,
                    claim_hash,
                ),
            )
            conn.execute("COMMIT;")
            return ExecutionClaim(
                claim_id=claim_id,
                crossing_id=crossing_id,
                executor_principal_id=executor_principal_id,
                session_id=session_id,
                canonical_hash=canonical_hash,
                status="issued",
                issued_at=now_iso,
                expires_at=exp_ts,
                approval_or_warrant_id=approval_or_warrant_id,
                result_digest=result_digest,
                evidence_id=evidence_id,
                verification_status=verification_status,
                context_hash=context_hash,
                claim_hash=claim_hash,
            )
        except Exception:
            with contextlib.suppress(sqlite3.Error):
                conn.execute("ROLLBACK;")
            raise
        finally:
            conn.close()

    def get_execution_claim(self, claim_id: str) -> ExecutionClaim | None:
        """Retrieve execution claim by ID."""
        conn = self._connect()
        try:
            row = conn.execute(
                """
                SELECT claim_id, crossing_id, executor_principal_id, session_id,
                       canonical_hash, status, issued_at, expires_at, consumed_at,
                       approval_or_warrant_id, result_digest, evidence_id,
                       verification_status, context_hash, claim_hash
                FROM execution_claims
                WHERE claim_id = ? LIMIT 1;
                """,
                (claim_id,),
            ).fetchone()
            if row is None:
                return None
            return ExecutionClaim(
                claim_id=str(row[0]),
                crossing_id=str(row[1]),
                executor_principal_id=str(row[2]),
                session_id=str(row[3]),
                canonical_hash=str(row[4]),
                status=str(row[5]),  # type: ignore[arg-type]
                issued_at=str(row[6]),
                expires_at=float(row[7]),
                consumed_at=str(row[8]) if row[8] is not None else None,
                approval_or_warrant_id=str(row[9]) if row[9] is not None else None,
                result_digest=str(row[10]) if row[10] is not None else None,
                evidence_id=str(row[11]) if row[11] is not None else None,
                verification_status=str(row[12]) if row[12] is not None else "unverified",
                context_hash=str(row[13]) if row[13] is not None else None,
                claim_hash=str(row[14]),
            )
        except sqlite3.Error as exc:
            raise ReceiptError(f"Failed to fetch execution claim: {exc}") from exc
        finally:
            conn.close()

    def get_execution_claim_for_crossing(self, crossing_id: str) -> ExecutionClaim | None:
        """Retrieve the latest execution claim for a crossing_id."""
        conn = self._connect()
        try:
            row = conn.execute(
                """
                SELECT claim_id, crossing_id, executor_principal_id, session_id,
                       canonical_hash, status, issued_at, expires_at, consumed_at,
                       approval_or_warrant_id, result_digest, evidence_id,
                       verification_status, context_hash, claim_hash
                FROM execution_claims
                WHERE crossing_id = ?
                ORDER BY ROWID DESC LIMIT 1;
                """,
                (crossing_id,),
            ).fetchone()
            if row is None:
                return None
            return ExecutionClaim(
                claim_id=str(row[0]),
                crossing_id=str(row[1]),
                executor_principal_id=str(row[2]),
                session_id=str(row[3]),
                canonical_hash=str(row[4]),
                status=str(row[5]),  # type: ignore[arg-type]
                issued_at=str(row[6]),
                expires_at=float(row[7]),
                consumed_at=str(row[8]) if row[8] is not None else None,
                approval_or_warrant_id=str(row[9]) if row[9] is not None else None,
                result_digest=str(row[10]) if row[10] is not None else None,
                evidence_id=str(row[11]) if row[11] is not None else None,
                verification_status=str(row[12]) if row[12] is not None else "unverified",
                context_hash=str(row[13]) if row[13] is not None else None,
                claim_hash=str(row[14]),
            )
        except sqlite3.Error as exc:
            raise ReceiptError(f"Failed to fetch execution claim for crossing: {exc}") from exc
        finally:
            conn.close()

    def consume_execution_claim(
        self,
        claim_id: str,
        *,
        executor_principal_id: str,
        crossing_id: str,
        session_id: str | None = None,
        canonical_hash: str | None = None,
        approval_or_warrant_id: str | None = None,
        result_digest: str | None = None,
        evidence_id: str | None = None,
        verification_status: str | None = None,
    ) -> ExecutionClaim:
        """Atomically validate and consume an execution claim for outcome reporting."""
        conn = self._connect()
        try:
            conn.execute("BEGIN IMMEDIATE;")
            row = conn.execute(
                """
                SELECT claim_id, crossing_id, executor_principal_id, session_id,
                       canonical_hash, status, issued_at, expires_at, consumed_at,
                       approval_or_warrant_id, result_digest, evidence_id,
                       verification_status, context_hash, claim_hash
                FROM execution_claims
                WHERE claim_id = ?;
                """,
                (claim_id,),
            ).fetchone()
            if row is None:
                raise ExecutionClaimError(f"Execution claim '{claim_id}' not found")

            claim = ExecutionClaim(
                claim_id=str(row[0]),
                crossing_id=str(row[1]),
                executor_principal_id=str(row[2]),
                session_id=str(row[3]),
                canonical_hash=str(row[4]),
                status=str(row[5]),  # type: ignore[arg-type]
                issued_at=str(row[6]),
                expires_at=float(row[7]),
                consumed_at=str(row[8]) if row[8] is not None else None,
                approval_or_warrant_id=str(row[9]) if row[9] is not None else None,
                result_digest=str(row[10]) if row[10] is not None else None,
                evidence_id=str(row[11]) if row[11] is not None else None,
                verification_status=str(row[12]) if row[12] is not None else "unverified",
                context_hash=str(row[13]) if row[13] is not None else None,
                claim_hash=str(row[14]),
            )

            if claim.crossing_id != crossing_id:
                raise ExecutionClaimError(
                    f"Execution claim '{claim_id}' was issued for crossing '{claim.crossing_id}', "
                    f"not '{crossing_id}'"
                )

            if canonical_hash is not None and claim.canonical_hash != canonical_hash:
                raise ExecutionClaimError(
                    f"Execution claim '{claim_id}' was issued for action hash "
                    f"'{claim.canonical_hash}', not '{canonical_hash}'"
                )

            if session_id is not None and claim.session_id != session_id:
                raise ExecutionClaimError(
                    f"Execution claim '{claim_id}' was issued for session "
                    f"'{claim.session_id}', not '{session_id}'"
                )

            # Check executor principal match (exact binding, no magic bypass)
            if claim.executor_principal_id != executor_principal_id:
                raise ExecutionClaimError(
                    f"Execution claim '{claim_id}' was issued to executor "
                    f"'{claim.executor_principal_id}', not caller '{executor_principal_id}'"
                )

            if (
                approval_or_warrant_id is not None
                and claim.approval_or_warrant_id
                and claim.approval_or_warrant_id != approval_or_warrant_id
            ):
                raise ExecutionClaimError(
                    f"Approval/warrant ID '{approval_or_warrant_id}' does not match "
                    f"claim binding '{claim.approval_or_warrant_id}'"
                )

            if (
                result_digest is not None
                and claim.result_digest
                and claim.result_digest.lower() != result_digest.lower()
            ):
                raise ExecutionClaimError(
                    f"Result digest mismatch on execution claim: expected "
                    f"'{claim.result_digest}', got '{result_digest}'"
                )

            if claim.status == "consumed":
                raise ExecutionClaimError(
                    f"Execution claim '{claim_id}' has already been consumed (replayed)"
                )

            if time.time() > claim.expires_at:
                conn.execute(
                    "UPDATE execution_claims SET status = 'expired' WHERE claim_id = ?;",
                    (claim_id,),
                )
                conn.execute("COMMIT;")
                raise ExecutionClaimError(f"Execution claim '{claim_id}' has expired")

            now_iso = utc_now_iso()
            final_res_dig = result_digest or claim.result_digest
            final_ev_id = evidence_id or claim.evidence_id
            final_ver_status = verification_status or claim.verification_status
            cur = conn.execute(
                """
                UPDATE execution_claims
                SET status = 'consumed', consumed_at = ?, result_digest = ?,
                    evidence_id = ?, verification_status = ?
                WHERE claim_id = ? AND status = 'issued';
                """,
                (now_iso, final_res_dig, final_ev_id, final_ver_status, claim_id),
            )
            if cur.rowcount == 0:
                raise ExecutionClaimError(
                    f"Execution claim '{claim_id}' could not be consumed "
                    "(concurrent outcome finalization or already consumed)"
                )
            conn.execute("COMMIT;")
            return ExecutionClaim(
                claim_id=claim.claim_id,
                crossing_id=claim.crossing_id,
                executor_principal_id=claim.executor_principal_id,
                session_id=claim.session_id,
                canonical_hash=claim.canonical_hash,
                status="consumed",
                issued_at=claim.issued_at,
                expires_at=claim.expires_at,
                consumed_at=now_iso,
                approval_or_warrant_id=claim.approval_or_warrant_id,
                result_digest=claim.result_digest,
                evidence_id=claim.evidence_id,
                verification_status=verification_status or claim.verification_status,
                context_hash=claim.context_hash,
                claim_hash=claim.claim_hash,
            )
        except Exception:
            with contextlib.suppress(sqlite3.Error):
                conn.execute("ROLLBACK;")
            raise
        finally:
            conn.close()

    def create_external_checkpoint(
        self,
        private_key_pem: bytes,
        *,
        anchor: CheckpointAnchor,
        key_id: str | None = None,
        key_ring: KeyRing | None = None,
        checkpoint_id: str | None = None,
        version: int = 2,
    ) -> SignedCheckpoint:
        """Create a signed, hash-chained checkpoint and store it in the external anchor."""
        from actentra_core.checkpoints import sign_checkpoint

        return sign_checkpoint(
            self.db_path,
            private_key_pem,
            anchor=anchor,
            key_ring=key_ring,
            checkpoint_id=checkpoint_id,
            version=version,
        )

    def verify_audit_trail(
        self,
        anchor: CheckpointAnchor,
        key_ring: KeyRing | bytes,
        *,
        verify_envelopes: bool = False,
        require_checkpoints: bool = True,
    ) -> AuditTrailVerificationResult:
        """Verify receipt hash chain, external checkpoint continuity, and anchoring."""
        from actentra_core.checkpoints import verify_audit_trail

        return verify_audit_trail(
            self.db_path,
            anchor,
            key_ring,
            verify_envelopes=verify_envelopes,
            require_checkpoints=require_checkpoints,
        )

    # =========================================================================
    # Phase 7: Action Execution Lifecycle & Durable Idempotency
    # =========================================================================

    def _row_to_lifecycle_record(self, row: tuple[Any, ...]) -> ActionLifecycleRecord:
        details_dict = json.loads(str(row[8])) if len(row) > 8 and row[8] else {}
        return ActionLifecycleRecord(
            crossing_id=str(row[0]),
            current_state=str(row[1]),  # type: ignore[arg-type]
            session_id=str(row[2]),
            principal_id=str(row[3]),
            canonical_hash=str(row[4]),
            idempotency_key=str(row[5]) if row[5] is not None else None,
            created_at=str(row[6]),
            updated_at=str(row[7]),
            details=details_dict,
        )

    def _row_to_transition_record(self, row: tuple[Any, ...]) -> ActionTransitionRecord:
        return ActionTransitionRecord(
            transition_id=str(row[0]),
            crossing_id=str(row[1]),
            from_state=str(row[2]),
            to_state=str(row[3]),
            transitioned_at=str(row[4]),
            actor_id=str(row[5]),
            reason=str(row[6]) if row[6] is not None else None,
        )

    def _row_to_idempotency_record(self, row: tuple[Any, ...]) -> IdempotencyRecord:
        resp_dict = json.loads(str(row[8])) if row[8] else None
        return IdempotencyRecord(
            idempotency_key=str(row[0]),
            principal_id=str(row[1]),
            canonical_hash=str(row[2]),
            tool=str(row[3]),
            verb=str(row[4]),
            crossing_id=str(row[5]),
            status=str(row[6]),  # type: ignore[arg-type]
            result_hash=str(row[7]) if row[7] is not None else None,
            response=resp_dict,
            created_at=str(row[9]),
            expires_at=float(row[10]),
        )

    def create_action_lifecycle(
        self,
        *,
        crossing_id: str,
        session_id: str,
        principal_id: str,
        canonical_hash: str,
        idempotency_key: str | None = None,
        initial_state: ActionLifecycleState = "created",
        details: dict[str, Any] | None = None,
        tenant_id: str = "default",
    ) -> ActionLifecycleRecord:
        """Transactionally initialize the lifecycle state machine for an action."""
        eff_tenant = tenant_id.strip() if tenant_id and tenant_id.strip() else "default"
        now_ts = utc_now_iso()
        details_json = canonicalize_json(details or {})
        conn = self._connect()
        try:
            conn.execute("BEGIN IMMEDIATE;")
            row = conn.execute(
                """
                SELECT crossing_id, current_state, session_id, principal_id,
                       canonical_hash, idempotency_key, created_at, updated_at, details_json
                FROM action_lifecycle WHERE crossing_id = ?;
                """,
                (crossing_id,),
            ).fetchone()
            if row is not None:
                conn.execute("COMMIT;")
                return self._row_to_lifecycle_record(row)

            conn.execute(
                """
                INSERT INTO action_lifecycle (
                    crossing_id, current_state, session_id, principal_id,
                    canonical_hash, idempotency_key, created_at, updated_at, details_json,
                    tenant_id
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?);
                """,
                (
                    crossing_id,
                    initial_state,
                    session_id,
                    principal_id,
                    canonical_hash,
                    idempotency_key,
                    now_ts,
                    now_ts,
                    details_json,
                    eff_tenant,
                ),
            )
            tr_id = f"tr_{uuid.uuid4().hex[:16]}"
            conn.execute(
                """
                INSERT INTO action_transitions (
                    transition_id, crossing_id, from_state,
                    to_state, transitioned_at, actor_id, reason
                ) VALUES (?, ?, 'none', ?, ?, ?, 'initial_creation');
                """,
                (tr_id, crossing_id, initial_state, now_ts, principal_id),
            )
            conn.execute("COMMIT;")
            get_global_metrics().increment("lifecycle_transitions_total")
            return ActionLifecycleRecord(
                crossing_id=crossing_id,
                current_state=initial_state,
                session_id=session_id,
                principal_id=principal_id,
                canonical_hash=canonical_hash,
                idempotency_key=idempotency_key,
                created_at=now_ts,
                updated_at=now_ts,
                details=details or {},
            )
        except sqlite3.Error as exc:
            with contextlib.suppress(sqlite3.Error):
                conn.execute("ROLLBACK;")
            raise ReceiptError(f"Failed to create action lifecycle: {exc}") from exc
        finally:
            conn.close()

    def get_action_lifecycle(
        self, crossing_id: str, *, tenant_id: str | None = None
    ) -> ActionLifecycleRecord | None:
        """Fetch current action lifecycle record for a crossing (optionally tenant-scoped)."""
        conn = self._connect()
        try:
            if tenant_id is not None:
                row = conn.execute(
                    """
                    SELECT crossing_id, current_state, session_id, principal_id,
                           canonical_hash, idempotency_key, created_at, updated_at, details_json
                    FROM action_lifecycle WHERE crossing_id = ? AND tenant_id = ?;
                    """,
                    (crossing_id, tenant_id),
                ).fetchone()
            else:
                row = conn.execute(
                    """
                    SELECT crossing_id, current_state, session_id, principal_id,
                           canonical_hash, idempotency_key, created_at, updated_at, details_json
                    FROM action_lifecycle WHERE crossing_id = ?;
                    """,
                    (crossing_id,),
                ).fetchone()
            return self._row_to_lifecycle_record(row) if row is not None else None
        except sqlite3.Error as exc:
            raise ReceiptError(f"Failed to fetch action lifecycle: {exc}") from exc
        finally:
            conn.close()

    def transition_action_state(
        self,
        crossing_id: str,
        to_state: ActionLifecycleState,
        *,
        actor_id: str,
        reason: str | None = None,
        details: dict[str, Any] | None = None,
    ) -> ActionLifecycleRecord:
        """Atomically validate and record a state transition in the action lifecycle."""
        now_ts = utc_now_iso()
        conn = self._connect()
        try:
            conn.execute("BEGIN IMMEDIATE;")
            row = conn.execute(
                """
                SELECT crossing_id, current_state, session_id, principal_id,
                       canonical_hash, idempotency_key, created_at, updated_at, details_json
                FROM action_lifecycle WHERE crossing_id = ?;
                """,
                (crossing_id,),
            ).fetchone()
            if row is None:
                conn.execute("ROLLBACK;")
                raise ReceiptError(
                    f"Action lifecycle record for crossing '{crossing_id}' not found"
                )

            current_rec = self._row_to_lifecycle_record(row)
            from_state = current_rec.current_state

            # Validate legal transition
            try:
                validate_lifecycle_transition(from_state, to_state, crossing_id=crossing_id)
            except InvalidStateTransitionError:
                conn.execute("ROLLBACK;")
                get_global_metrics().increment("lifecycle_invalid_transitions_blocked")
                raise

            merged_details = dict(current_rec.details)
            if details:
                merged_details.update(details)
            details_json = canonicalize_json(merged_details)

            conn.execute(
                """
                UPDATE action_lifecycle
                SET current_state = ?, updated_at = ?, details_json = ?
                WHERE crossing_id = ?;
                """,
                (to_state, now_ts, details_json, crossing_id),
            )
            tr_id = f"tr_{uuid.uuid4().hex[:16]}"
            conn.execute(
                """
                INSERT INTO action_transitions (
                    transition_id, crossing_id, from_state,
                    to_state, transitioned_at, actor_id, reason
                ) VALUES (?, ?, ?, ?, ?, ?, ?);
                """,
                (tr_id, crossing_id, from_state, to_state, now_ts, actor_id, reason),
            )
            conn.execute("COMMIT;")
            get_global_metrics().increment("lifecycle_transitions_total")
            return ActionLifecycleRecord(
                crossing_id=current_rec.crossing_id,
                current_state=to_state,
                session_id=current_rec.session_id,
                principal_id=current_rec.principal_id,
                canonical_hash=current_rec.canonical_hash,
                idempotency_key=current_rec.idempotency_key,
                created_at=current_rec.created_at,
                updated_at=now_ts,
                details=merged_details,
            )
        except sqlite3.Error as exc:
            with contextlib.suppress(sqlite3.Error):
                conn.execute("ROLLBACK;")
            raise ReceiptError(f"Failed to transition action state: {exc}") from exc
        finally:
            conn.close()

    def list_action_transitions(
        self, crossing_id: str, *, tenant_id: str | None = None
    ) -> list[ActionTransitionRecord]:
        """List all transitions recorded for a crossing in chronological order."""
        conn = self._connect()
        try:
            if tenant_id is not None:
                rows = conn.execute(
                    """
                    SELECT t.transition_id, t.crossing_id, t.from_state, t.to_state,
                           t.transitioned_at, t.actor_id, t.reason
                    FROM action_transitions t
                    INNER JOIN action_lifecycle l ON t.crossing_id = l.crossing_id
                    WHERE t.crossing_id = ? AND l.tenant_id = ?
                    ORDER BY t.rowid ASC;
                    """,
                    (crossing_id, tenant_id),
                ).fetchall()
            else:
                rows = conn.execute(
                    """
                    SELECT transition_id, crossing_id, from_state, to_state,
                           transitioned_at, actor_id, reason
                    FROM action_transitions
                    WHERE crossing_id = ?
                    ORDER BY rowid ASC;
                    """,
                    (crossing_id,),
                ).fetchall()
            return [self._row_to_transition_record(r) for r in rows]
        except sqlite3.Error as exc:
            raise ReceiptError(f"Failed to list action transitions: {exc}") from exc
        finally:
            conn.close()

    def register_idempotency_key(
        self,
        *,
        idempotency_key: str,
        principal_id: str,
        canonical_hash: str,
        tool: str,
        verb: str,
        crossing_id: str,
        ttl_seconds: float = 86400.0,
    ) -> IdempotencyRecord | None:
        """Register an idempotency key or retrieve existing cached result (Invariant I16).

        Returns:
            IdempotencyRecord if execution previously completed/failed and can be replayed safely.
            None if this is a new execution registered as 'in_flight'.

        Raises:
            IdempotencyConflictError: if the key is reused with a different canonical_hash.
            IdempotencyInFlightError: if an execution with this key is already running.
            ReconciliationRequiredError: if the previous execution ended uncertainly.
        """
        now = time.time()
        now_iso = utc_now_iso()
        expires_at = now + ttl_seconds
        conn = self._connect()
        try:
            conn.execute("BEGIN IMMEDIATE;")
            row = conn.execute(
                """
                SELECT idempotency_key, principal_id, canonical_hash, tool, verb,
                       crossing_id, status, result_hash, response_json, created_at, expires_at
                FROM idempotency_records
                WHERE principal_id = ? AND idempotency_key = ?;
                """,
                (principal_id, idempotency_key),
            ).fetchone()

            if row is not None:
                rec = self._row_to_idempotency_record(row)
                # 1. Conflict check: canonical action hash must match
                if rec.canonical_hash != canonical_hash:
                    conn.execute("ROLLBACK;")
                    get_global_metrics().increment("idempotency_conflicts")
                    raise IdempotencyConflictError(
                        idempotency_key,
                        principal_id,
                        f"Action payload mismatch (existing hash {rec.canonical_hash} "
                        f"!= requested hash {canonical_hash})",
                    )

                # 2. In-flight check
                if rec.status == "in_flight":
                    if rec.is_expired:
                        # Expired while in flight -> mark reconciliation required
                        conn.execute(
                            """
                            UPDATE idempotency_records SET status = 'reconciliation_required'
                            WHERE principal_id = ? AND idempotency_key = ?;
                            """,
                            (principal_id, idempotency_key),
                        )
                        conn.execute("COMMIT;")
                        get_global_metrics().increment("idempotency_reconciliation_required")
                        raise ReconciliationRequiredError(
                            idempotency_key, principal_id, rec.crossing_id
                        )
                    conn.execute("ROLLBACK;")
                    get_global_metrics().increment("idempotency_in_flight_blocks")
                    raise IdempotencyInFlightError(idempotency_key, principal_id, rec.crossing_id)

                # 3. Uncertain check
                if rec.status == "reconciliation_required":
                    conn.execute("ROLLBACK;")
                    get_global_metrics().increment("idempotency_reconciliation_required")
                    raise ReconciliationRequiredError(
                        idempotency_key, principal_id, rec.crossing_id
                    )

                # 4. Completed or failed -> replay cached result only if not expired
                if rec.is_expired:
                    conn.execute(
                        "DELETE FROM idempotency_records "
                        "WHERE principal_id = ? AND idempotency_key = ?;",
                        (principal_id, idempotency_key),
                    )
                else:
                    conn.execute("COMMIT;")
                    get_global_metrics().increment("idempotency_cached_hits")
                    return rec

            # Fresh registration: insert as in_flight
            conn.execute(
                """
                INSERT INTO idempotency_records (
                    idempotency_key, principal_id, canonical_hash, tool, verb,
                    crossing_id, status, created_at, expires_at
                ) VALUES (?, ?, ?, ?, ?, ?, 'in_flight', ?, ?);
                """,
                (
                    idempotency_key,
                    principal_id,
                    canonical_hash,
                    tool,
                    verb,
                    crossing_id,
                    now_iso,
                    expires_at,
                ),
            )
            conn.execute("COMMIT;")
            get_global_metrics().increment("idempotency_registered")
            return None
        except sqlite3.Error as exc:
            with contextlib.suppress(sqlite3.Error):
                conn.execute("ROLLBACK;")
            raise ReceiptError(f"Failed to register idempotency key: {exc}") from exc
        finally:
            conn.close()

    def get_idempotency_record(
        self, principal_id: str, idempotency_key: str
    ) -> IdempotencyRecord | None:
        """Fetch idempotency record for principal and key if one exists."""
        conn = self._connect()
        try:
            row = conn.execute(
                """
                SELECT idempotency_key, principal_id, canonical_hash, tool, verb,
                       crossing_id, status, result_hash, response_json, created_at, expires_at
                FROM idempotency_records
                WHERE principal_id = ? AND idempotency_key = ?;
                """,
                (principal_id, idempotency_key),
            ).fetchone()
            return self._row_to_idempotency_record(row) if row is not None else None
        except sqlite3.Error as exc:
            raise ReceiptError(f"Failed to fetch idempotency record: {exc}") from exc
        finally:
            conn.close()

    def finalize_idempotency_key(
        self,
        *,
        idempotency_key: str,
        principal_id: str,
        crossing_id: str,
        status: IdempotencyStatus,
        result_hash: str | None = None,
        response: dict[str, Any] | None = None,
    ) -> None:
        """Transactionally finalize an idempotency record upon completion or failure."""
        resp_json = canonicalize_json(response) if response is not None else None
        conn = self._connect()
        try:
            conn.execute("BEGIN IMMEDIATE;")
            conn.execute(
                """
                UPDATE idempotency_records
                SET status = ?, result_hash = ?, response_json = ?
                WHERE principal_id = ? AND idempotency_key = ? AND crossing_id = ?;
                """,
                (status, result_hash, resp_json, principal_id, idempotency_key, crossing_id),
            )
            conn.execute("COMMIT;")
        except sqlite3.Error as exc:
            with contextlib.suppress(sqlite3.Error):
                conn.execute("ROLLBACK;")
            raise ReceiptError(f"Failed to finalize idempotency key: {exc}") from exc
        finally:
            conn.close()

    def cleanup_expired_idempotency_records(self) -> int:
        """Purge completed/failed idempotency records whose retention TTL has elapsed."""
        now = time.time()
        conn = self._connect()
        try:
            conn.execute("BEGIN IMMEDIATE;")
            cur = conn.execute(
                """
                DELETE FROM idempotency_records
                WHERE expires_at < ? AND status IN ('completed', 'failed');
                """,
                (now,),
            )
            deleted = cur.rowcount
            conn.execute("COMMIT;")
            return deleted
        except sqlite3.Error as exc:
            with contextlib.suppress(sqlite3.Error):
                conn.execute("ROLLBACK;")
            raise ReceiptError(f"Failed to cleanup expired idempotency records: {exc}") from exc
        finally:
            conn.close()

    def cleanup_expired_leases(self, now: float | None = None) -> int:
        """Atomically expire active resource leases whose expiration timestamp has passed."""
        curr_time = now if now is not None else time.time()
        now_iso = utc_lease_iso(curr_time)
        conn = self._connect()
        try:
            conn.execute("BEGIN IMMEDIATE;")
            cur = conn.execute(
                "UPDATE resource_leases SET status = 'expired' "
                "WHERE status = 'active' AND expires_at <= ?;",
                (now_iso,),
            )
            count = cur.rowcount
            conn.execute("COMMIT;")
            return count
        except sqlite3.Error as exc:
            with contextlib.suppress(sqlite3.Error):
                conn.execute("ROLLBACK;")
            raise ReceiptError(f"Failed to cleanup expired leases: {exc}") from exc
        finally:
            conn.close()

    def cleanup_expired_claims(self, now: float | None = None) -> int:
        """Atomically expire active execution claims whose expiration timestamp has passed."""
        curr_time = now if now is not None else time.time()
        conn = self._connect()
        try:
            conn.execute("BEGIN IMMEDIATE;")
            cur = conn.execute(
                "UPDATE execution_claims SET status = 'expired' "
                "WHERE status = 'issued' AND expires_at < ?;",
                (curr_time,),
            )
            count = cur.rowcount
            conn.execute("COMMIT;")
            return count
        except sqlite3.Error as exc:
            with contextlib.suppress(sqlite3.Error):
                conn.execute("ROLLBACK;")
            raise ReceiptError(f"Failed to cleanup expired execution claims: {exc}") from exc
        finally:
            conn.close()

    def validate_database_integrity(self) -> tuple[bool, str]:
        """Validate SQLite B-tree structure, receipt sequence continuity, and hash chaining."""
        conn = self._connect()
        try:
            # 1. SQLite low-level integrity check
            check_row = conn.execute("PRAGMA quick_check;").fetchone()
            if not check_row or check_row[0] != "ok":
                detail = check_row[0] if check_row else "unknown error"
                get_global_metrics().increment("storage_integrity_checks_failed")
                return (False, f"SQLite integrity check failed: {detail}")

            # 2. Receipt sequence and hash chain continuity check
            rows = conn.execute(
                "SELECT seq, prev_hash, entry_hash FROM receipts ORDER BY seq ASC;"
            ).fetchall()
            expected_seq = 1
            expected_prev = GENESIS_HASH
            for row in rows:
                seq, prev_hash, entry_hash = int(row[0]), str(row[1]), str(row[2])
                if seq != expected_seq:
                    get_global_metrics().increment("storage_integrity_checks_failed")
                    return (
                        False,
                        f"Sequence gap in receipts: expected {expected_seq}, found {seq}",
                    )
                if prev_hash != expected_prev:
                    get_global_metrics().increment("storage_integrity_checks_failed")
                    return (
                        False,
                        f"Hash chain break at seq {seq}: "
                        f"expected prev_hash {expected_prev}, found {prev_hash}",
                    )
                expected_seq += 1
                expected_prev = entry_hash

            get_global_metrics().increment("storage_integrity_checks_passed")
            return (True, "OK")
        except sqlite3.Error as exc:
            get_global_metrics().increment("storage_integrity_checks_failed")
            return (False, f"Database error during integrity check: {exc}")
        finally:
            conn.close()

    # --- Tenant Management ---

    def create_tenant(
        self,
        tenant_id: str,
        *,
        display_name: str,
        org_id: str | None = None,
        created_by: str,
        metadata: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Create a tenant record in SQLite."""
        clean_tid = tenant_id.strip()
        if not clean_tid:
            raise ReceiptError("tenant_id cannot be empty")
        now_iso = utc_now_iso()
        meta_json = canonicalize_json(metadata or {})
        conn = self._connect()
        try:
            conn.execute("BEGIN IMMEDIATE;")
            conn.execute(
                """
                INSERT INTO tenants (
                    tenant_id, display_name, org_id, status, created_at, created_by, metadata_json
                ) VALUES (?, ?, ?, 'active', ?, ?, ?);
                """,
                (
                    clean_tid,
                    display_name.strip() or clean_tid,
                    org_id,
                    now_iso,
                    created_by,
                    meta_json,
                ),
            )
            conn.execute("COMMIT;")
            return {
                "tenant_id": clean_tid,
                "display_name": display_name.strip() or clean_tid,
                "org_id": org_id,
                "status": "active",
                "created_at": now_iso,
                "created_by": created_by,
                "metadata": metadata or {},
            }
        except sqlite3.IntegrityError as exc:
            with contextlib.suppress(sqlite3.Error):
                conn.execute("ROLLBACK;")
            raise ReceiptError(f"Tenant '{clean_tid}' already exists") from exc
        except sqlite3.Error as exc:
            with contextlib.suppress(sqlite3.Error):
                conn.execute("ROLLBACK;")
            raise ReceiptError(f"Failed to create tenant: {exc}") from exc
        finally:
            conn.close()

    def get_tenant(self, tenant_id: str) -> dict[str, Any] | None:
        """Fetch a tenant record by tenant_id."""
        conn = self._connect()
        try:
            row = conn.execute(
                "SELECT tenant_id, display_name, org_id, status, "
                "created_at, created_by, metadata_json "
                "FROM tenants WHERE tenant_id = ? LIMIT 1;",
                (tenant_id.strip(),),
            ).fetchone()
            if row is None:
                return None
            return {
                "tenant_id": str(row[0]),
                "display_name": str(row[1]),
                "org_id": str(row[2]) if row[2] is not None else None,
                "status": str(row[3]),
                "created_at": str(row[4]),
                "created_by": str(row[5]),
                "metadata": json.loads(str(row[6])) if row[6] else {},
            }
        except sqlite3.Error as exc:
            raise ReceiptError(f"Failed to get tenant: {exc}") from exc
        finally:
            conn.close()

    def list_tenants(self, *, limit: int = 100, offset: int = 0) -> list[dict[str, Any]]:
        """List registered tenants."""
        limit = max(1, min(limit, 500))
        offset = max(0, offset)
        conn = self._connect()
        try:
            rows = conn.execute(
                "SELECT tenant_id, display_name, org_id, status, "
                "created_at, created_by, metadata_json "
                "FROM tenants ORDER BY created_at ASC LIMIT ? OFFSET ?;",
                (limit, offset),
            ).fetchall()
            return [
                {
                    "tenant_id": str(r[0]),
                    "display_name": str(r[1]),
                    "org_id": str(r[2]) if r[2] is not None else None,
                    "status": str(r[3]),
                    "created_at": str(r[4]),
                    "created_by": str(r[5]),
                    "metadata": json.loads(str(r[6])) if r[6] else {},
                }
                for r in rows
            ]
        except sqlite3.Error as exc:
            raise ReceiptError(f"Failed to list tenants: {exc}") from exc
        finally:
            conn.close()

    # --- RBAC Role Assignments & Admin Audit Events ---

    def assign_role(
        self,
        *,
        principal_id: str,
        role: str,
        tenant_id: str = "default",
        granted_by: str,
        expires_at: float | None = None,
        reason: str | None = None,
    ) -> dict[str, Any]:
        """Persist an active role assignment for a principal within a tenant."""
        clean_pid = principal_id.strip()
        clean_role = role.strip().lower()
        clean_tenant = tenant_id.strip() or "default"
        now_iso = utc_now_iso()
        assignment_id = f"role_{uuid.uuid4().hex[:16]}"
        conn = self._connect()
        try:
            conn.execute("BEGIN IMMEDIATE;")
            conn.execute(
                """
                INSERT INTO role_assignments (
                    assignment_id, principal_id, role, tenant_id, granted_by,
                    granted_at, expires_at, revoked, reason
                ) VALUES (?, ?, ?, ?, ?, ?, ?, 0, ?);
                """,
                (
                    assignment_id,
                    clean_pid,
                    clean_role,
                    clean_tenant,
                    granted_by,
                    now_iso,
                    expires_at,
                    reason,
                ),
            )
            conn.execute("COMMIT;")
            return {
                "assignment_id": assignment_id,
                "principal_id": clean_pid,
                "role": clean_role,
                "tenant_id": clean_tenant,
                "granted_by": granted_by,
                "granted_at": now_iso,
                "expires_at": expires_at,
                "revoked": False,
                "reason": reason,
            }
        except sqlite3.Error as exc:
            with contextlib.suppress(sqlite3.Error):
                conn.execute("ROLLBACK;")
            raise ReceiptError(f"Failed to assign role: {exc}") from exc
        finally:
            conn.close()

    def revoke_role(
        self,
        *,
        assignment_id: str | None = None,
        principal_id: str | None = None,
        role: str | None = None,
        tenant_id: str | None = None,
        revoked_by: str,
        reason: str | None = None,
    ) -> int:
        """Revoke active role assignment(s) by assignment_id or (principal_id, role)."""
        now_iso = utc_now_iso()
        conn = self._connect()
        try:
            conn.execute("BEGIN IMMEDIATE;")
            if assignment_id is not None:
                if tenant_id is not None:
                    cur = conn.execute(
                        "UPDATE role_assignments SET revoked = 1, revoked_at = ?, revoked_by = ?, "
                        "reason = COALESCE(?, reason) "
                        "WHERE assignment_id = ? AND tenant_id = ? AND revoked = 0;",
                        (now_iso, revoked_by, reason, assignment_id, tenant_id),
                    )
                else:
                    cur = conn.execute(
                        "UPDATE role_assignments SET revoked = 1, revoked_at = ?, revoked_by = ?, "
                        "reason = COALESCE(?, reason) "
                        "WHERE assignment_id = ? AND revoked = 0;",
                        (now_iso, revoked_by, reason, assignment_id),
                    )
            elif principal_id is not None:
                clean_p = principal_id.strip()
                if role is not None and tenant_id is not None:
                    cur = conn.execute(
                        "UPDATE role_assignments SET revoked = 1, revoked_at = ?, revoked_by = ?, "
                        "reason = COALESCE(?, reason) "
                        "WHERE principal_id = ? AND role = ? AND tenant_id = ? AND revoked = 0;",
                        (now_iso, revoked_by, reason, clean_p, role.strip().lower(), tenant_id),
                    )
                elif role is not None:
                    cur = conn.execute(
                        "UPDATE role_assignments SET revoked = 1, revoked_at = ?, revoked_by = ?, "
                        "reason = COALESCE(?, reason) "
                        "WHERE principal_id = ? AND role = ? AND revoked = 0;",
                        (now_iso, revoked_by, reason, clean_p, role.strip().lower()),
                    )
                elif tenant_id is not None:
                    cur = conn.execute(
                        "UPDATE role_assignments SET revoked = 1, revoked_at = ?, revoked_by = ?, "
                        "reason = COALESCE(?, reason) "
                        "WHERE principal_id = ? AND tenant_id = ? AND revoked = 0;",
                        (now_iso, revoked_by, reason, clean_p, tenant_id),
                    )
                else:
                    cur = conn.execute(
                        "UPDATE role_assignments SET revoked = 1, revoked_at = ?, revoked_by = ?, "
                        "reason = COALESCE(?, reason) "
                        "WHERE principal_id = ? AND revoked = 0;",
                        (now_iso, revoked_by, reason, clean_p),
                    )
            else:
                conn.execute("ROLLBACK;")
                return 0
            count = cur.rowcount
            conn.execute("COMMIT;")
            return count
        except sqlite3.Error as exc:
            with contextlib.suppress(sqlite3.Error):
                conn.execute("ROLLBACK;")
            raise ReceiptError(f"Failed to revoke role: {exc}") from exc
        finally:
            conn.close()

    def list_role_assignments(
        self,
        *,
        principal_id: str | None = None,
        tenant_id: str | None = None,
        include_revoked: bool = False,
        limit: int = 100,
    ) -> list[dict[str, Any]]:
        """List role assignments with optional principal, tenant, and revocation filters."""
        limit = max(1, min(limit, 500))
        conn = self._connect()
        try:
            _cols = (
                "SELECT assignment_id, principal_id, role, tenant_id, granted_by, granted_at, "
                "expires_at, revoked, revoked_at, revoked_by, reason FROM role_assignments "
            )
            _order = " ORDER BY granted_at DESC LIMIT ?;"
            rev_filter = "" if include_revoked else "revoked = 0"
            if principal_id is not None and tenant_id is not None:
                where = "WHERE principal_id = ? AND tenant_id = ?" + (
                    " AND " + rev_filter if rev_filter else ""
                )
                rows = conn.execute(
                    _cols + where + _order,
                    (principal_id.strip(), tenant_id, limit),
                ).fetchall()
            elif principal_id is not None:
                where = "WHERE principal_id = ?" + (" AND " + rev_filter if rev_filter else "")
                rows = conn.execute(
                    _cols + where + _order,
                    (principal_id.strip(), limit),
                ).fetchall()
            elif tenant_id is not None:
                where = "WHERE tenant_id = ?" + (" AND " + rev_filter if rev_filter else "")
                rows = conn.execute(
                    _cols + where + _order,
                    (tenant_id, limit),
                ).fetchall()
            else:
                where = ("WHERE " + rev_filter) if rev_filter else ""
                rows = conn.execute(_cols + where + _order, (limit,)).fetchall()
            now = time.time()
            out: list[dict[str, Any]] = []
            for r in rows:
                exp = float(r[6]) if r[6] is not None else None
                expired = exp is not None and now > exp
                if not include_revoked and expired:
                    continue
                out.append(
                    {
                        "assignment_id": str(r[0]),
                        "principal_id": str(r[1]),
                        "role": str(r[2]),
                        "tenant_id": str(r[3]),
                        "granted_by": str(r[4]),
                        "granted_at": str(r[5]),
                        "expires_at": exp,
                        "revoked": bool(r[7]),
                        "revoked_at": str(r[8]) if r[8] is not None else None,
                        "revoked_by": str(r[9]) if r[9] is not None else None,
                        "reason": str(r[10]) if r[10] is not None else None,
                    }
                )
            return out
        except sqlite3.Error as exc:
            raise ReceiptError(f"Failed to list role assignments: {exc}") from exc
        finally:
            conn.close()

    def get_active_roles(
        self, principal_id: str, *, tenant_id: str = "default"
    ) -> tuple[str, ...]:
        """Return currently active, non-expired, non-revoked roles for principal in tenant."""
        rows = self.list_role_assignments(
            principal_id=principal_id, tenant_id=tenant_id, include_revoked=False
        )
        return tuple(dict.fromkeys(r["role"] for r in rows))

    def record_admin_audit_event(
        self,
        *,
        tenant_id: str,
        actor_principal_id: str,
        actor_principal_type: str,
        action: str,
        target_type: str,
        target_id: str,
        outcome: str,
        details: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Persist an immutable administrative audit event."""
        event_id = f"adm_{uuid.uuid4().hex[:16]}"
        now_iso = utc_now_iso()
        details_json = canonicalize_json(details or {})
        conn = self._connect()
        try:
            conn.execute("BEGIN IMMEDIATE;")
            conn.execute(
                """
                INSERT INTO admin_audit_events (
                    event_id, ts, tenant_id, actor_principal_id, actor_principal_type,
                    action, target_type, target_id, outcome, details_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?);
                """,
                (
                    event_id,
                    now_iso,
                    tenant_id,
                    actor_principal_id,
                    actor_principal_type,
                    action,
                    target_type,
                    target_id,
                    outcome,
                    details_json,
                ),
            )
            conn.execute("COMMIT;")
            return {
                "event_id": event_id,
                "ts": now_iso,
                "tenant_id": tenant_id,
                "actor_principal_id": actor_principal_id,
                "actor_principal_type": actor_principal_type,
                "action": action,
                "target_type": target_type,
                "target_id": target_id,
                "outcome": outcome,
                "details": details or {},
            }
        except sqlite3.Error as exc:
            with contextlib.suppress(sqlite3.Error):
                conn.execute("ROLLBACK;")
            raise ReceiptError(f"Failed to record admin audit event: {exc}") from exc
        finally:
            conn.close()

    def list_admin_audit_events(
        self,
        *,
        tenant_id: str | None = None,
        action: str | None = None,
        limit: int = 100,
        offset: int = 0,
    ) -> list[dict[str, Any]]:
        """Query administrative audit events (bounded, optionally tenant-scoped)."""
        limit = max(1, min(limit, 500))
        offset = max(0, offset)
        conn = self._connect()
        try:
            _cols = (
                "SELECT event_id, ts, tenant_id, actor_principal_id, actor_principal_type, "
                "action, target_type, target_id, outcome, details_json FROM admin_audit_events "
            )
            _order = " ORDER BY ts DESC LIMIT ? OFFSET ?;"
            if tenant_id is not None and action is not None:
                rows = conn.execute(
                    _cols + "WHERE tenant_id = ? AND action = ?" + _order,
                    (tenant_id, action, limit, offset),
                ).fetchall()
            elif tenant_id is not None:
                rows = conn.execute(
                    _cols + "WHERE tenant_id = ?" + _order,
                    (tenant_id, limit, offset),
                ).fetchall()
            elif action is not None:
                rows = conn.execute(
                    _cols + "WHERE action = ?" + _order,
                    (action, limit, offset),
                ).fetchall()
            else:
                rows = conn.execute(_cols + _order, (limit, offset)).fetchall()
            return [
                {
                    "event_id": str(r[0]),
                    "ts": str(r[1]),
                    "tenant_id": str(r[2]),
                    "actor_principal_id": str(r[3]),
                    "actor_principal_type": str(r[4]),
                    "action": str(r[5]),
                    "target_type": str(r[6]),
                    "target_id": str(r[7]),
                    "outcome": str(r[8]),
                    "details": json.loads(str(r[9])) if r[9] else {},
                }
                for r in rows
            ]
        except sqlite3.Error as exc:
            raise ReceiptError(f"Failed to list admin audit events: {exc}") from exc
        finally:
            conn.close()

    # --- Policy Lifecycle Persistence ---

    def _row_to_policy_version(self, row: tuple[Any, ...]) -> dict[str, Any]:
        return {
            "version_id": str(row[0]),
            "policy_id": str(row[1]),
            "version_num": int(row[2]),
            "tenant_id": str(row[3]),
            "scope_level": str(row[4]),
            "scope_target": str(row[5]),
            "yaml_text": str(row[6]),
            "content_sha256": str(row[7]),
            "status": str(row[8]),
            "created_by": str(row[9]),
            "created_at": str(row[10]),
            "approved_by": str(row[11]) if row[11] is not None else None,
            "approved_at": str(row[12]) if row[12] is not None else None,
            "activated_by": str(row[13]) if row[13] is not None else None,
            "activated_at": str(row[14]) if row[14] is not None else None,
            "retired_at": str(row[15]) if row[15] is not None else None,
            "reason": str(row[16]) if row[16] is not None else None,
        }

    def create_policy_version(
        self,
        *,
        policy_id: str,
        yaml_text: str,
        content_sha256: str,
        tenant_id: str = "default",
        scope_level: str = "tenant",
        scope_target: str = "*",
        created_by: str,
        reason: str | None = None,
    ) -> dict[str, Any]:
        """Create a new immutable policy draft version in SQLite."""
        version_id = f"polv_{uuid.uuid4().hex[:16]}"
        now_iso = utc_now_iso()
        clean_tid = tenant_id.strip() or "default"
        clean_pid = policy_id.strip()
        conn = self._connect()
        try:
            conn.execute("BEGIN IMMEDIATE;")
            row = conn.execute(
                "SELECT COALESCE(MAX(version_num), 0) FROM policy_versions "
                "WHERE tenant_id = ? AND policy_id = ?;",
                (clean_tid, clean_pid),
            ).fetchone()
            next_num = int(row[0]) + 1 if row else 1
            conn.execute(
                """
                INSERT INTO policy_versions (
                    version_id, policy_id, version_num, tenant_id, scope_level, scope_target,
                    yaml_text, content_sha256, status, created_by, created_at, reason
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'draft', ?, ?, ?);
                """,
                (
                    version_id,
                    clean_pid,
                    next_num,
                    clean_tid,
                    scope_level,
                    scope_target,
                    yaml_text,
                    content_sha256,
                    created_by,
                    now_iso,
                    reason,
                ),
            )
            conn.execute("COMMIT;")
            return {
                "version_id": version_id,
                "policy_id": clean_pid,
                "version_num": next_num,
                "tenant_id": clean_tid,
                "scope_level": scope_level,
                "scope_target": scope_target,
                "yaml_text": yaml_text,
                "content_sha256": content_sha256,
                "status": "draft",
                "created_by": created_by,
                "created_at": now_iso,
                "approved_by": None,
                "approved_at": None,
                "activated_by": None,
                "activated_at": None,
                "retired_at": None,
                "reason": reason,
            }
        except sqlite3.Error as exc:
            with contextlib.suppress(sqlite3.Error):
                conn.execute("ROLLBACK;")
            raise ReceiptError(f"Failed to create policy version: {exc}") from exc
        finally:
            conn.close()

    def get_policy_version(
        self, version_id: str, *, tenant_id: str | None = None
    ) -> dict[str, Any] | None:
        """Fetch an immutable policy version record."""
        conn = self._connect()
        try:
            _cols = (
                "SELECT version_id, policy_id, version_num, tenant_id, scope_level, scope_target, "
                "yaml_text, content_sha256, status, created_by, created_at, approved_by, "
                "approved_at, activated_by, activated_at, retired_at, reason FROM policy_versions "
            )
            if tenant_id is not None:
                row = conn.execute(
                    _cols + "WHERE version_id = ? AND tenant_id = ?;",
                    (version_id, tenant_id),
                ).fetchone()
            else:
                row = conn.execute(
                    _cols + "WHERE version_id = ?;",
                    (version_id,),
                ).fetchone()
            return self._row_to_policy_version(row) if row is not None else None
        except sqlite3.Error as exc:
            raise ReceiptError(f"Failed to get policy version: {exc}") from exc
        finally:
            conn.close()

    def list_policy_versions(
        self,
        *,
        tenant_id: str | None = None,
        policy_id: str | None = None,
        status: str | None = None,
        limit: int = 100,
    ) -> list[dict[str, Any]]:
        """List policy versions with optional tenant, policy_id, and status filters."""
        limit = max(1, min(limit, 500))
        conn = self._connect()
        try:
            _cols = (
                "SELECT version_id, policy_id, version_num, tenant_id, scope_level, scope_target, "
                "yaml_text, content_sha256, status, created_by, created_at, approved_by, "
                "approved_at, activated_by, activated_at, retired_at, reason FROM policy_versions "
            )
            _order = " ORDER BY version_num DESC LIMIT ?;"
            if tenant_id is not None and policy_id is not None and status is not None:
                rows = conn.execute(
                    _cols + "WHERE tenant_id = ? AND policy_id = ? AND status = ?" + _order,
                    (tenant_id, policy_id, status, limit),
                ).fetchall()
            elif tenant_id is not None and policy_id is not None:
                rows = conn.execute(
                    _cols + "WHERE tenant_id = ? AND policy_id = ?" + _order,
                    (tenant_id, policy_id, limit),
                ).fetchall()
            elif tenant_id is not None and status is not None:
                rows = conn.execute(
                    _cols + "WHERE tenant_id = ? AND status = ?" + _order,
                    (tenant_id, status, limit),
                ).fetchall()
            elif tenant_id is not None:
                rows = conn.execute(
                    _cols + "WHERE tenant_id = ?" + _order,
                    (tenant_id, limit),
                ).fetchall()
            elif policy_id is not None and status is not None:
                rows = conn.execute(
                    _cols + "WHERE policy_id = ? AND status = ?" + _order,
                    (policy_id, status, limit),
                ).fetchall()
            elif policy_id is not None:
                rows = conn.execute(
                    _cols + "WHERE policy_id = ?" + _order,
                    (policy_id, limit),
                ).fetchall()
            elif status is not None:
                rows = conn.execute(
                    _cols + "WHERE status = ?" + _order,
                    (status, limit),
                ).fetchall()
            else:
                rows = conn.execute(_cols + _order, (limit,)).fetchall()
            return [self._row_to_policy_version(r) for r in rows]
        except sqlite3.Error as exc:
            raise ReceiptError(f"Failed to list policy versions: {exc}") from exc
        finally:
            conn.close()

    def get_active_policy_version(
        self,
        *,
        tenant_id: str = "default",
        scope_level: str = "tenant",
        scope_target: str = "*",
    ) -> dict[str, Any] | None:
        """Fetch the currently active policy version for a tenant and scope."""
        conn = self._connect()
        try:
            row = conn.execute(
                "SELECT version_id, policy_id, version_num, tenant_id, scope_level, scope_target, "
                "yaml_text, content_sha256, status, created_by, created_at, approved_by, "
                "approved_at, activated_by, activated_at, retired_at, reason "
                "FROM policy_versions "
                "WHERE tenant_id = ? AND scope_level = ? AND scope_target = ? "
                "AND status = 'active' LIMIT 1;",
                (tenant_id, scope_level, scope_target),
            ).fetchone()
            return self._row_to_policy_version(row) if row is not None else None
        except sqlite3.Error as exc:
            raise ReceiptError(f"Failed to get active policy version: {exc}") from exc
        finally:
            conn.close()

    def transition_policy_version(
        self,
        version_id: str,
        *,
        to_status: str,
        actor_id: str,
        tenant_id: str | None = None,
        expected_active_version_num: int | None = None,
        reason: str | None = None,
    ) -> dict[str, Any]:
        """Atomically transition a policy version, enforcing lifecycle and concurrency guards."""
        now_iso = utc_now_iso()
        conn = self._connect()
        try:
            conn.execute("BEGIN IMMEDIATE;")
            _cols = (
                "SELECT version_id, policy_id, version_num, tenant_id, scope_level, scope_target, "
                "yaml_text, content_sha256, status, created_by, created_at, approved_by, "
                "approved_at, activated_by, activated_at, retired_at, reason FROM policy_versions "
            )
            if tenant_id is not None:
                row = conn.execute(
                    _cols + "WHERE version_id = ? AND tenant_id = ?;",
                    (version_id, tenant_id),
                ).fetchone()
            else:
                row = conn.execute(_cols + "WHERE version_id = ?;", (version_id,)).fetchone()
            if row is None:
                conn.execute("ROLLBACK;")
                raise ReceiptError(f"Policy version '{version_id}' not found")

            rec = self._row_to_policy_version(row)
            cur_status = rec["status"]
            if cur_status == "unsafe" and to_status != "unsafe":
                conn.execute("ROLLBACK;")
                raise ReceiptError(
                    f"Policy version '{version_id}' is marked unsafe and cannot transition"
                )

            allowed_from: dict[str, set[str]] = {
                "validated": {"draft"},
                "pending_approval": {"validated"},
                "approved": {"pending_approval"},
                "active": {"approved", "retired", "rolled_back"},
                "retired": {"active", "approved"},
                "rolled_back": {"active"},
                "unsafe": {
                    "draft",
                    "validated",
                    "pending_approval",
                    "approved",
                    "active",
                    "retired",
                    "rolled_back",
                },
            }
            if to_status not in allowed_from or cur_status not in allowed_from[to_status]:
                conn.execute("ROLLBACK;")
                raise ReceiptError(
                    f"Invalid policy lifecycle transition: {cur_status!r} -> {to_status!r}"
                )

            if to_status == "active":
                active_row = conn.execute(
                    "SELECT version_id, version_num FROM policy_versions "
                    "WHERE tenant_id = ? AND scope_level = ? AND scope_target = ? "
                    "AND status = 'active' LIMIT 1;",
                    (rec["tenant_id"], rec["scope_level"], rec["scope_target"]),
                ).fetchone()
                cur_active_num = int(active_row[1]) if active_row is not None else 0
                if (
                    expected_active_version_num is not None
                    and cur_active_num != expected_active_version_num
                ):
                    conn.execute("ROLLBACK;")
                    raise ReceiptError(
                        f"Concurrent policy update conflict: expected active version "
                        f"{expected_active_version_num}, found {cur_active_num}"
                    )
                if active_row is not None and str(active_row[0]) != version_id:
                    retire_to = (
                        "rolled_back" if cur_status in ("retired", "rolled_back") else "retired"
                    )
                    conn.execute(
                        "UPDATE policy_versions SET status = ?, retired_at = ? "
                        "WHERE version_id = ?;",
                        (retire_to, now_iso, str(active_row[0])),
                    )
                conn.execute(
                    "UPDATE policy_versions SET status = 'active', activated_by = ?, "
                    "activated_at = ?, reason = COALESCE(?, reason) WHERE version_id = ?;",
                    (actor_id, now_iso, reason, version_id),
                )
            elif to_status == "approved":
                conn.execute(
                    "UPDATE policy_versions SET status = 'approved', approved_by = ?, "
                    "approved_at = ?, reason = COALESCE(?, reason) WHERE version_id = ?;",
                    (actor_id, now_iso, reason, version_id),
                )
            elif to_status in ("retired", "rolled_back"):
                conn.execute(
                    "UPDATE policy_versions SET status = ?, retired_at = ?, "
                    "reason = COALESCE(?, reason) WHERE version_id = ?;",
                    (to_status, now_iso, reason, version_id),
                )
            else:
                conn.execute(
                    "UPDATE policy_versions SET status = ?, reason = COALESCE(?, reason) "
                    "WHERE version_id = ?;",
                    (to_status, reason, version_id),
                )
            conn.execute("COMMIT;")
        except ReceiptError:
            raise
        except sqlite3.Error as exc:
            with contextlib.suppress(sqlite3.Error):
                conn.execute("ROLLBACK;")
            raise ReceiptError(f"Failed to transition policy version: {exc}") from exc
        finally:
            conn.close()

        updated = self.get_policy_version(version_id, tenant_id=tenant_id)
        assert updated is not None
        return updated

    # --- Retention Governance ---

    def set_retention_policy(
        self,
        tenant_id: str,
        *,
        min_retention_days: int = 90,
        legal_hold: bool = False,
        updated_by: str,
    ) -> dict[str, Any]:
        """Configure per-tenant audit retention and legal hold policy."""
        clean_tid = tenant_id.strip() or "default"
        days = max(1, int(min_retention_days))
        now_iso = utc_now_iso()
        conn = self._connect()
        try:
            conn.execute("BEGIN IMMEDIATE;")
            conn.execute(
                """
                INSERT INTO retention_policies (
                    tenant_id, min_retention_days, legal_hold, updated_by, updated_at
                ) VALUES (?, ?, ?, ?, ?)
                ON CONFLICT(tenant_id) DO UPDATE SET
                    min_retention_days = excluded.min_retention_days,
                    legal_hold = excluded.legal_hold,
                    updated_by = excluded.updated_by,
                    updated_at = excluded.updated_at;
                """,
                (clean_tid, days, 1 if legal_hold else 0, updated_by, now_iso),
            )
            conn.execute("COMMIT;")
            return {
                "tenant_id": clean_tid,
                "min_retention_days": days,
                "legal_hold": bool(legal_hold),
                "updated_by": updated_by,
                "updated_at": now_iso,
            }
        except sqlite3.Error as exc:
            with contextlib.suppress(sqlite3.Error):
                conn.execute("ROLLBACK;")
            raise ReceiptError(f"Failed to set retention policy: {exc}") from exc
        finally:
            conn.close()

    def get_retention_policy(self, tenant_id: str = "default") -> dict[str, Any]:
        """Fetch retention policy for a tenant (defaults to 90 days, no legal hold)."""
        clean_tid = tenant_id.strip() or "default"
        conn = self._connect()
        try:
            row = conn.execute(
                "SELECT tenant_id, min_retention_days, legal_hold, updated_by, updated_at "
                "FROM retention_policies WHERE tenant_id = ? LIMIT 1;",
                (clean_tid,),
            ).fetchone()
            if row is None:
                return {
                    "tenant_id": clean_tid,
                    "min_retention_days": 90,
                    "legal_hold": False,
                    "updated_by": "system:default",
                    "updated_at": None,
                }
            return {
                "tenant_id": str(row[0]),
                "min_retention_days": int(row[1]),
                "legal_hold": bool(row[2]),
                "updated_by": str(row[3]),
                "updated_at": str(row[4]),
            }
        except sqlite3.Error as exc:
            raise ReceiptError(f"Failed to get retention policy: {exc}") from exc
        finally:
            conn.close()

    def check_retention_allows_purge(
        self,
        tenant_id: str,
        *,
        record_age_days: float,
    ) -> tuple[bool, str]:
        """Return (allowed, reason); fails closed if legal_hold or within min_retention_days."""
        pol = self.get_retention_policy(tenant_id)
        if pol["legal_hold"]:
            return False, f"Legal hold active for tenant '{pol['tenant_id']}'"
        if record_age_days < float(pol["min_retention_days"]):
            return (
                False,
                f"Record age {record_age_days:.1f}d is within min_retention_days "
                f"({pol['min_retention_days']}d)",
            )
        return True, "Retention window elapsed"

    def recover_system_state(self) -> dict[str, Any]:
        """Unified startup recovery reconciling state from any prior crashes or abrupt restarts."""
        # 1. Stale approvals cleanup
        recovered_approvals = self.cleanup_expired_approvals()

        # 2. Stale resource leases cleanup
        recovered_leases = self.cleanup_expired_leases()

        # 3. Stale execution claims cleanup
        recovered_claims = self.cleanup_expired_claims()

        # 4. In-flight action lifecycles and idempotency records recovery
        conn = self._connect()
        recovered_actions = 0
        recovered_idempotencies = 0
        try:
            conn.execute("BEGIN IMMEDIATE;")
            in_flight_actions = conn.execute(
                "SELECT crossing_id, current_state FROM action_lifecycle "
                "WHERE current_state IN ('claimed', 'executing', 'verification_pending');"
            ).fetchall()
            now_iso = utc_now_iso()
            for cid, st in in_flight_actions:
                cid_str = str(cid)
                conn.execute(
                    "UPDATE action_lifecycle SET current_state = 'reconciliation_required', "
                    "updated_at = ? WHERE crossing_id = ?;",
                    (now_iso, cid_str),
                )
                tr_id = f"tr_{uuid.uuid4().hex[:16]}"
                conn.execute(
                    "INSERT INTO action_transitions "
                    "(transition_id, crossing_id, from_state, to_state, "
                    "transitioned_at, actor_id, reason) "
                    "VALUES (?, ?, ?, 'reconciliation_required', ?, "
                    "'system:recovery', 'recovered_during_startup');",
                    (tr_id, cid_str, str(st), now_iso),
                )
                recovered_actions += 1

            cur = conn.execute(
                "UPDATE idempotency_records SET status = 'reconciliation_required' "
                "WHERE status = 'in_flight';"
            )
            recovered_idempotencies = cur.rowcount
            conn.execute("COMMIT;")
        except sqlite3.Error as exc:
            with contextlib.suppress(sqlite3.Error):
                conn.execute("ROLLBACK;")
            raise ReceiptError(f"Failed to recover in-flight lifecycle state: {exc}") from exc
        finally:
            conn.close()

        # 5. Interrupted execution decisions without outcomes
        recovered_outcomes = self.recover_pending_outcomes()

        # 6. Cleanup leftover checkpoint temp files (.tmp_*)
        tmp_cleaned = 0
        parent_dir = self._db_path.parent
        if parent_dir.exists():
            for tmp_file in parent_dir.glob(".tmp_*"):
                with contextlib.suppress(OSError):
                    tmp_file.unlink()
                    tmp_cleaned += 1

        get_global_metrics().increment("storage_recoveries_completed")

        return {
            "approvals_expired": recovered_approvals,
            "leases_expired": recovered_leases,
            "claims_expired": recovered_claims,
            "actions_reconciled": recovered_actions,
            "idempotency_reconciled": recovered_idempotencies,
            "outcomes_recovered": len(recovered_outcomes),
            "temporary_files_cleaned": tmp_cleaned,
        }


def verify_log(
    db_path: str | Path,
    *,
    verify_envelopes: bool = False,
    chunk_size: int = 500,
) -> VerificationResult:
    """Verify hash-chain integrity, sequence continuity, and digests in bounded streaming memory.

    If verify_envelopes is True, additionally verifies that stored action envelopes
    exist for each decision receipt and their recomputed action hash matches the decision.
    """
    path = Path(db_path)
    if not path.exists():
        return VerificationResult(
            ok=False,
            total_records=0,
            last_hash=GENESIS_HASH,
            errors=(f"Receipt database not found: {path}",),
        )

    errors: list[str] = []
    expected_prev = GENESIS_HASH
    expected_seq = 1
    last_hash = GENESIS_HASH
    total_records = 0

    try:
        store = ReceiptStore(path)
    except Exception as exc:
        return VerificationResult(
            ok=False,
            total_records=0,
            last_hash=GENESIS_HASH,
            errors=(f"Unable to read receipt database: {exc}",),
        )

    conn: sqlite3.Connection | None = None
    if verify_envelopes:
        try:
            conn = store._connect()
        except sqlite3.Error:
            conn = None

    try:
        for rec in store.iter_records_stream(chunk_size=chunk_size):
            total_records += 1
            if rec.seq != expected_seq:
                errors.append(f"seq {rec.seq}: expected sequence number {expected_seq}")
            if rec.prev_hash != expected_prev:
                errors.append(
                    f"seq {rec.seq}: prev_hash mismatch "
                    f"(expected {expected_prev}, got {rec.prev_hash})"
                )
            computed = _compute_entry_hash(
                seq=rec.seq,
                record_type=rec.record_type,
                crossing_id=rec.crossing_id,
                session_id=rec.session_id,
                canonical_hash=rec.canonical_hash,
                policy_version=rec.policy_version,
                verdict=rec.verdict,
                rule_id=rec.rule_id,
                reason=rec.reason,
                risk_tags=rec.risk_tags,
                shadow=rec.shadow,
                status=rec.status,
                result_hash=rec.result_hash,
                error=rec.error,
                ts=rec.ts,
                prev_hash=rec.prev_hash,
                evidence_status=rec.evidence_status,
                initiating_principal_id=rec.initiating_principal_id,
                effective_principal_id=rec.effective_principal_id,
                delegating_principal_id=rec.delegating_principal_id,
                delegation_grant_id=rec.delegation_grant_id,
                auth_method=rec.auth_method,
                auth_assurance=rec.auth_assurance,
                provenance_digest=rec.provenance_digest,
                taint_level=rec.taint_level,
                claimed_identity=rec.claimed_identity,
                tenant_id=rec.tenant_id,
            )
            if computed != rec.entry_hash:
                errors.append(
                    f"seq {rec.seq}: entry_hash mismatch "
                    f"(computed {computed}, stored {rec.entry_hash})"
                )

            if verify_envelopes and rec.record_type == "decision" and conn is not None:
                cur = conn.execute(
                    "SELECT envelope_json FROM action_envelopes WHERE crossing_id = ?;",
                    (rec.crossing_id,),
                )
                env_row = cur.fetchone()
                if env_row is None or not env_row[0]:
                    errors.append(
                        f"seq {rec.seq} (crossing {rec.crossing_id}): "
                        "missing stored action envelope"
                    )
                else:
                    try:
                        env_data = json.loads(env_row[0])
                        action_data = env_data.get("action") or {}
                        agent_data = env_data.get("agent") or {}
                        act_spec = ActionSpec(
                            tool=str(action_data.get("tool", "")),
                            verb=str(action_data.get("verb", "other")),
                            resource=str(action_data.get("resource", "")),
                            params=action_data.get("params") or {},
                            idempotency_key=action_data.get("idempotency_key"),
                        )
                        computed_act_hash = compute_action_hash(
                            envelope_version=str(env_data.get("envelope_version", "1")),
                            session_id=str(env_data.get("session_id", "")),
                            agent_id=str(agent_data.get("id", "")),
                            action=act_spec,
                        )
                        if computed_act_hash != rec.canonical_hash:
                            errors.append(
                                f"seq {rec.seq} (crossing {rec.crossing_id}): "
                                "envelope action hash mismatch "
                                f"(computed {computed_act_hash}, receipt {rec.canonical_hash})"
                            )
                    except Exception as exc:
                        errors.append(
                            f"seq {rec.seq} (crossing {rec.crossing_id}): "
                            f"envelope verification error: {exc}"
                        )

            expected_prev = rec.entry_hash
            last_hash = rec.entry_hash
            expected_seq += 1
    except (ReceiptError, sqlite3.Error, json.JSONDecodeError) as exc:
        errors.append(f"Unable to read receipt database: {exc}")
    finally:
        if conn is not None:
            conn.close()

    return VerificationResult(
        ok=len(errors) == 0,
        total_records=total_records,
        last_hash=last_hash,
        errors=tuple(errors),
    )


def export_jsonl(
    db_path: str | Path,
    out_path: str | Path,
    *,
    chunk_size: int = 500,
) -> int:
    """Export all receipt records to a JSONL file in bounded streaming chunks."""
    store = ReceiptStore(db_path)
    out = Path(out_path)
    out.parent.mkdir(parents=True, exist_ok=True)
    count = 0
    with out.open("w", encoding="utf-8", newline="\n") as fh:
        for rec in store.iter_records_stream(chunk_size=chunk_size):
            fh.write(json.dumps(rec.to_dict(), ensure_ascii=False) + "\n")
            count += 1
    return count
