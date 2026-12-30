"""Stage 4 regression tests: verify_audit_bundle() empty-history & integrity contract."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest

from actentra import Boundary
from actentra_core.checkpoints import (
    KeyRing,
    MemoryCheckpointAnchor,
    create_key_record,
    generate_ed25519_keypair,
    sign_checkpoint,
    verify_audit_bundle,
)
from actentra_core.policy import load_policy_yaml
from actentra_core.receipts import GENESIS_HASH, ReceiptStore
from actentra_gateway.services import AppServices

_POLICY = """
version: 1
policy_id: "audit-bundle-stage4"
defaults:
  verdict: deny
rules:
  - id: allow-read
    match:
      tool: "fs.read"
    verdict: allow
"""


def _make_services_with_records(
    tmp_path: Path,
) -> tuple[AppServices, MemoryCheckpointAnchor, KeyRing, bytes]:
    db_path = tmp_path / "audit.db"
    target = tmp_path / "file.txt"
    target.write_text("hello", encoding="utf-8")

    priv_pem, pub_pem = generate_ed25519_keypair()
    key_ring = KeyRing([create_key_record(pub_pem)])
    anchor = MemoryCheckpointAnchor()

    store = ReceiptStore(db_path)
    boundary = Boundary(policy=load_policy_yaml(_POLICY), receipt_store=store)
    boundary.run(
        tool="fs.read",
        verb="read",
        resource=f"path:{target}",
        params={"path": str(target)},
        fn=lambda _e, _d: "hello",
    )
    sign_checkpoint(db_path, priv_pem, anchor=anchor, key_ring=key_ring)
    services = AppServices(boundary)
    return services, anchor, key_ring, priv_pem


def test_empty_dict_and_unattested_empty_bundles_fail_closed() -> None:
    """Original vulnerability: verify_audit_bundle({}) must no longer succeed."""
    res_empty_dict = verify_audit_bundle({})
    assert res_empty_dict.ok is False
    assert res_empty_dict.divergence_type == "RECEIPT_TAMPERING"
    assert any("receipts" in e for e in res_empty_dict.errors)

    res_missing_receipts = verify_audit_bundle({"external_checkpoints": []})
    assert res_missing_receipts.ok is False
    assert any("receipts" in e for e in res_missing_receipts.errors)

    res_bare_empty = verify_audit_bundle({"receipts": []})
    assert res_bare_empty.ok is False
    assert any("empty-history" in e for e in res_bare_empty.errors)

    res_empty_no_attest = verify_audit_bundle({"receipts": [], "external_checkpoints": []})
    assert res_empty_no_attest.ok is False


def test_valid_empty_history_accepted_when_explicitly_attested(tmp_path: Path) -> None:
    """Explicit allow_empty=True and genuine empty export_audit_bundle() both pass."""
    res_opt_in = verify_audit_bundle({"receipts": []}, allow_empty=True)
    assert res_opt_in.ok is True
    assert res_opt_in.receipts_verified == 0
    assert res_opt_in.head_hash == GENESIS_HASH

    store = ReceiptStore(tmp_path / "empty.db")
    boundary = Boundary(policy=load_policy_yaml(_POLICY), receipt_store=store)
    services = AppServices(boundary)
    empty_bundle = services.export_audit_bundle()
    res_exported = verify_audit_bundle(empty_bundle)
    assert res_exported.ok is True
    assert res_exported.receipts_verified == 0
    assert res_exported.head_hash == GENESIS_HASH


def test_complete_bundle_and_external_anchor_expectations(tmp_path: Path) -> None:
    """Complete bundle verifies offline and rejects missing/mismatched expectations."""
    services, anchor, key_ring, _priv = _make_services_with_records(tmp_path)
    bundle = services.export_audit_bundle(checkpoint_anchor=anchor, key_ring=key_ring)

    res_ok = verify_audit_bundle(
        bundle,
        expected_head_seq=len(bundle["receipts"]),
        expected_head_hash=bundle["integrity"]["head_hash"],
        expected_checkpoint_seq=1,
        trusted_key_ring=key_ring,
        require_checkpoints=True,
    )
    assert res_ok.ok is True
    assert res_ok.receipts_verified == len(bundle["receipts"])
    assert res_ok.checkpoints_verified == 1

    # Missing checkpoints fails when required or expected
    no_cp_bundle = {**bundle, "external_checkpoints": []}
    res_no_cp = verify_audit_bundle(no_cp_bundle, require_checkpoints=True)
    assert res_no_cp.ok is False
    assert res_no_cp.divergence_type == "MISSING_CHECKPOINTS"

    res_exp_cp = verify_audit_bundle(no_cp_bundle, expected_checkpoint_seq=1)
    assert res_exp_cp.ok is False
    assert res_exp_cp.divergence_type == "MISSING_CHECKPOINTS"

    # Expected head_seq / head_hash mismatch
    res_bad_seq = verify_audit_bundle(bundle, expected_head_seq=len(bundle["receipts"]) + 1)
    assert res_bad_seq.ok is False
    assert res_bad_seq.divergence_type == "ROLLBACK"

    res_bad_hash = verify_audit_bundle(bundle, expected_head_hash="sha256:" + ("f" * 64))
    assert res_bad_hash.ok is False
    assert res_bad_hash.divergence_type == "CHAIN_REWRITE"

    # Out-of-band trusted key ring mismatch
    _, other_pub = generate_ed25519_keypair()
    other_ring = KeyRing([create_key_record(other_pub)])
    res_bad_key = verify_audit_bundle(bundle, trusted_key_ring=other_ring)
    assert res_bad_key.ok is False
    assert res_bad_key.divergence_type == "SIGNATURE_FORGERY"


def test_truncation_tampering_and_sequence_mismatch(tmp_path: Path) -> None:
    """Truncated, altered, and out-of-order bundles are all detected."""
    services, anchor, key_ring, _priv = _make_services_with_records(tmp_path)
    bundle = services.export_audit_bundle(checkpoint_anchor=anchor, key_ring=key_ring)

    # Truncated receipt sequence (against integrity metadata and checkpoint)
    truncated = {**bundle, "receipts": bundle["receipts"][:-1]}
    res_trunc = verify_audit_bundle(truncated)
    assert res_trunc.ok is False
    assert res_trunc.divergence_type == "ROLLBACK"

    # Altered receipt field
    altered_recs = [dict(r) for r in bundle["receipts"]]
    altered_recs[0]["reason"] = "tampered-reason"
    res_alt_rec = verify_audit_bundle({**bundle, "receipts": altered_recs})
    assert res_alt_rec.ok is False
    assert res_alt_rec.divergence_type == "RECEIPT_TAMPERING"

    # Sequence mismatch
    bad_seq_recs = [dict(r) for r in bundle["receipts"]]
    bad_seq_recs[0]["seq"] = 99
    res_seq = verify_audit_bundle({**bundle, "receipts": bad_seq_recs})
    assert res_seq.ok is False
    assert res_seq.divergence_type == "RECEIPT_TAMPERING"

    # Altered checkpoint signature
    bad_cps = [dict(c) for c in bundle["external_checkpoints"]]
    bad_cps[0]["head_hash"] = "sha256:" + ("a" * 64)
    res_alt_cp = verify_audit_bundle({**bundle, "external_checkpoints": bad_cps})
    assert res_alt_cp.ok is False
    assert res_alt_cp.divergence_type == "SIGNATURE_FORGERY"


@pytest.mark.parametrize(
    "bad_input",
    [
        [],
        "not-a-dict",
        {"receipts": "not-a-list"},
        {"receipts": [123]},
        {"receipts": [{"seq": 1}]},
        {"receipts": [], "external_checkpoints": "not-a-list"},
        {"receipts": [], "key_manifest": "not-a-dict"},
        {"receipts": [], "integrity": "not-a-dict"},
        {"receipts": [], "integrity": {"ok": False}},
    ],
)
def test_malformed_bundles_fail_safely(bad_input: Any) -> None:
    """Malformed bundle inputs return ok=False without raising unhandled exceptions."""
    res = verify_audit_bundle(bad_input)
    assert res.ok is False
    assert len(res.errors) >= 1
