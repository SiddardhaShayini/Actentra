"""Phase 4 Checkpoint 8 tests: Audit receipts, non-secret evidence, and DB migrations."""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path

from actentra.boundary import Boundary
from actentra_core.canonicalize import hash_canonical
from actentra_core.envelope import build_envelope
from actentra_core.identity import (
    DEFAULT_AGENT_SCOPES,
    AuthAssuranceLevel,
    CallerContext,
    CredentialMetadata,
    DelegationRegistry,
    PrincipalType,
    make_local_caller_context,
)
from actentra_core.policy import parse_policy_dict
from actentra_core.provenance import ProvenanceOriginType, build_provenance_item
from actentra_core.receipts import GENESIS_HASH, ReceiptStore, verify_log


def test_receipts_record_phase4_evidence_without_secrets(tmp_path: Path) -> None:
    target = tmp_path / "item.txt"
    target.write_text("ok", encoding="utf-8")

    policy = parse_policy_dict(
        {
            "version": 1,
            "policy_id": "audit-p4",
            "mode": "enforce",
            "defaults": {"verdict": "deny"},
            "rules": [
                {
                    "id": "allow-read",
                    "match": {"tool": "fs.read", "verb": "read"},
                    "verdict": "allow",
                }
            ],
        }
    )
    store = ReceiptStore(tmp_path / "receipts.db")
    boundary = Boundary(policy=policy, receipt_store=store, session_id="s-audit", agent_id="ag-1")

    ctx = CallerContext(
        principal_type=PrincipalType.DELEGATED_AGENT,
        principal_id="ag-1",
        authenticated=True,
        trust_domain="prod",
        scopes=DEFAULT_AGENT_SCOPES,
        allowed_agents=("ag-1",),
        delegated_by="alice",
        delegation_grant_id="grant-123",
        authenticated_principal_id="ag-1",
        initiating_principal_id="alice",
        credential=CredentialMetadata(
            auth_method="signed_ed25519",
            issuer="idp",
            credential_id="cred-secret-id",
            assurance_level=AuthAssuranceLevel.SIGNED_TOKEN,
        ),
    )
    prov = [
        build_provenance_item(
            source="doc:1",
            origin_type=ProvenanceOriginType.RETRIEVED_DOCUMENT,
            content="sensitive-raw-text-should-not-be-in-receipt",
        )
    ]
    res = boundary.execute(
        tool="fs.read",
        verb="read",
        resource=f"path:{target.as_posix()}",
        params={"path": str(target)},
        provenance=prov,
        fn=lambda _e, _d: "done",
        caller_context=ctx,
    )
    assert res == "done"

    recs = store.iter_records()
    dec_rec = next(r for r in recs if r.record_type == "decision")
    assert dec_rec.initiating_principal_id == "alice"
    assert dec_rec.effective_principal_id == "ag-1"
    assert dec_rec.delegating_principal_id == "alice"
    assert dec_rec.delegation_grant_id == "grant-123"
    assert dec_rec.auth_method == "signed_ed25519"
    assert dec_rec.auth_assurance == "signed_token"
    assert dec_rec.taint_level == "untrusted"
    assert dec_rec.provenance_digest is not None
    assert dec_rec.identity_evidence_classification == "authenticated"
    assert "sensitive-raw-text-should-not-be-in-receipt" not in json.dumps(dec_rec.to_dict())

    v_res = verify_log(store.db_path)
    assert v_res.ok is True, v_res.errors


def test_pre_phase4_database_migration_and_historical_compatibility(tmp_path: Path) -> None:
    db_path = tmp_path / "legacy.db"
    ts = "2026-01-01T00:00:00.000Z"
    canon_hash = "sha256:" + ("a" * 64)
    entry_hash = hash_canonical(
        {
            "seq": 1,
            "record_type": "decision",
            "crossing_id": "cross-legacy-1",
            "session_id": "sess-legacy",
            "canonical_hash": canon_hash,
            "policy_version": "1",
            "verdict": "allow",
            "rule_id": "r1",
            "reason": "legacy",
            "risk_tags": [],
            "shadow": False,
            "status": None,
            "result_hash": None,
            "error": None,
            "ts": ts,
            "prev_hash": GENESIS_HASH,
        }
    )

    conn = sqlite3.connect(db_path)
    conn.execute(
        """
        CREATE TABLE receipts (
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
            status TEXT,
            result_hash TEXT,
            error TEXT,
            ts TEXT NOT NULL,
            prev_hash TEXT NOT NULL,
            entry_hash TEXT NOT NULL,
            evidence_status TEXT
        );
        """
    )
    conn.execute(
        """
        INSERT INTO receipts (
            seq, record_type, crossing_id, session_id, canonical_hash,
            policy_version, verdict, rule_id, reason, risk_tags_json,
            shadow, status, result_hash, error, ts, prev_hash, entry_hash,
            evidence_status
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);
        """,
        (
            1,
            "decision",
            "cross-legacy-1",
            "sess-legacy",
            canon_hash,
            "1",
            "allow",
            "r1",
            "legacy",
            "[]",
            0,
            None,
            None,
            None,
            ts,
            GENESIS_HASH,
            entry_hash,
            None,
        ),
    )
    conn.commit()
    conn.close()

    # Open with Phase 4 ReceiptStore -> migrates cleanly
    store = ReceiptStore(db_path)
    legacy_rec = store.get_decision_receipt("cross-legacy-1")
    assert legacy_rec is not None
    assert legacy_rec.identity_evidence_classification == "historical_pre_phase4"
    assert legacy_rec.auth_method is None

    # Appending a new Phase 4 receipt works and hash chain remains valid
    target = tmp_path / "new.txt"
    env = build_envelope(
        tool="fs.read",
        verb="read",
        resource=f"path:{target.as_posix()}",
    )
    from actentra_core.verdict import Decision, Verdict

    dec = Decision(
        verdict=Verdict.ALLOW,
        rule_id="r2",
        reason="ok",
        policy_version="1",
        canonical_hash=env.canonical_hash,
    )
    new_rec = store.record_decision(
        env,
        dec,
        effective_principal_id="new-agent",
        auth_method="signed_ed25519",
        auth_assurance="signed_token",
    )
    assert new_rec.identity_evidence_classification == "authenticated"

    v_res = verify_log(store.db_path)
    assert v_res.ok is True, v_res.errors
    assert v_res.total_records == 2


def test_durable_delegation_and_revocation_persistence(tmp_path: Path) -> None:
    db_path = tmp_path / "durable.db"
    store = ReceiptStore(db_path)
    reg = DelegationRegistry()
    alice = make_local_caller_context("alice")
    grant = reg.register_grant(
        delegator=alice,
        delegatee_id="bob",
        allowed_agents=("bob",),
        scopes=DEFAULT_AGENT_SCOPES,
        ttl_seconds=300.0,
    )
    store.save_delegation_grant(grant)
    store.save_revocation(kind="credential", target_id="cred-99", reason="expired_early")

    # Re-open fresh store
    store2 = ReceiptStore(db_path)
    grants = store2.load_delegation_grants()
    assert len(grants) == 1
    assert grants[0]["grant_id"] == grant.grant_id
    assert grants[0]["revoked"] is False

    store2.mark_delegation_grant_revoked(grant.grant_id)
    revs = store2.load_revocations()
    assert len(revs) == 1
    assert revs[0]["target_id"] == "cred-99"
