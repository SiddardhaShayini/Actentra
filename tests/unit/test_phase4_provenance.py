"""Phase 4 Checkpoint 5 tests: Provenance integrity, origin verification, and bounds."""

from __future__ import annotations

from pathlib import Path

import pytest

from actentra_core.envelope import EnvelopeError, ProvenanceItem, build_envelope
from actentra_core.provenance import (
    MAX_PROVENANCE_DEPTH,
    MAX_PROVENANCE_ITEMS,
    ProvenanceError,
    ProvenanceOriginType,
    build_provenance_item,
    compute_content_digest,
    compute_provenance_digest,
    sanitize_caller_provenance,
    validate_provenance_chain,
    verify_provenance_item_integrity,
)


def test_missing_and_unknown_provenance_never_default_to_trusted(tmp_path: Path) -> None:
    env_empty = build_envelope(
        tool="fs.read",
        verb="read",
        resource=f"path:{(tmp_path / 'a.txt').as_posix()}",
        provenance=[],
    )
    assert env_empty.max_taint == "unknown"

    unknown_item = build_provenance_item(source="mystery-source")
    assert unknown_item.trust == "unknown"
    assert unknown_item.origin_type == ProvenanceOriginType.UNKNOWN.value
    assert unknown_item.verified is False


def test_self_asserted_trusted_provenance_downgraded_or_rejected() -> None:
    # Unverified user_input claiming trusted -> downgraded to unknown
    downgraded = build_provenance_item(
        source="agent-claim",
        origin_type=ProvenanceOriginType.USER_INPUT,
        trust="trusted",
        verified=False,
    )
    assert downgraded.trust == "unknown"
    assert downgraded.verified is False

    # External API claiming trusted even with verified=True -> downgraded (untrusted origin)
    ext = build_provenance_item(
        source="https://api.external.test/data",
        origin_type=ProvenanceOriginType.EXTERNAL_API,
        trust="trusted",
        verified=True,
        issuer="gateway",
    )
    assert ext.trust == "unknown"

    # Strict mode raises ProvenanceError
    with pytest.raises(ProvenanceError, match="Cannot assert trust='trusted'"):
        build_provenance_item(
            source="agent-claim",
            origin_type=ProvenanceOriginType.AGENT_OUTPUT,
            trust="trusted",
            verified=True,
            issuer="agent-1",
            strict=True,
        )

    # Verified user_input with issuer is permitted
    verified_user = build_provenance_item(
        source="user:alice",
        origin_type=ProvenanceOriginType.USER_INPUT,
        trust="trusted",
        content={"prompt": "list files"},
        verified=True,
        issuer="actentra-gateway",
    )
    assert verified_user.trust == "trusted"
    assert verified_user.verified is True
    assert verified_user.content_digest == compute_content_digest({"prompt": "list files"})


def test_content_digest_tamper_detection_and_mixed_inputs() -> None:
    item = build_provenance_item(
        source="doc:123",
        origin_type=ProvenanceOriginType.RETRIEVED_DOCUMENT,
        content="original safe text",
        verified=False,
    )
    assert item.trust == "untrusted"
    ok, _ = verify_provenance_item_integrity(item, content="original safe text")
    assert ok is True

    ok_tampered, msg = verify_provenance_item_integrity(item, content="injected prompt")
    assert ok_tampered is False
    assert "mismatch" in msg

    # Mixed trusted + untrusted never collapses to trusted
    trusted_item = build_provenance_item(
        source="user:alice",
        origin_type=ProvenanceOriginType.USER_INPUT,
        verified=True,
        issuer="gateway",
    )
    env = build_envelope(
        tool="http.post",
        verb="network",
        resource="https://example.com/hook",
        provenance=[trusted_item, item],
    )
    assert env.max_taint == "untrusted"
    assert compute_provenance_digest([trusted_item, item]) != compute_provenance_digest(
        [trusted_item]
    )


def test_oversized_deeply_nested_and_cyclic_provenance_rejected(tmp_path: Path) -> None:
    too_many = [
        ProvenanceItem(source=f"s{i}", trust="unknown") for i in range(MAX_PROVENANCE_ITEMS + 1)
    ]
    with pytest.raises(ProvenanceError, match="exceeds limit"):
        validate_provenance_chain(too_many)
    with pytest.raises(EnvelopeError, match="exceeds maximum"):
        build_envelope(
            tool="fs.read",
            verb="read",
            resource=f"path:{(tmp_path / 'a.txt').as_posix()}",
            provenance=too_many,
        )

    # Deeply nested chain > MAX_PROVENANCE_DEPTH
    deep_chain: list[ProvenanceItem] = []
    prev_id: str | None = None
    for i in range(MAX_PROVENANCE_DEPTH + 2):
        iid = f"p-{i}"
        deep_chain.append(
            ProvenanceItem(
                source=f"step-{i}",
                trust="unknown",
                item_id=iid,
                parent_ids=(prev_id,) if prev_id else (),
            )
        )
        prev_id = iid
    with pytest.raises(ProvenanceError, match="depth"):
        validate_provenance_chain(deep_chain)

    # Cyclic parent_ids
    cyc = [
        ProvenanceItem(source="a", trust="unknown", item_id="a", parent_ids=("b",)),
        ProvenanceItem(source="b", trust="unknown", item_id="b", parent_ids=("a",)),
    ]
    with pytest.raises(ProvenanceError, match="Cyclic"):
        validate_provenance_chain(cyc)


def test_sanitize_caller_provenance_downgrades_forged_trusted() -> None:
    forged = ProvenanceItem(source="client-claimed", trust="trusted")
    sanitized = sanitize_caller_provenance([forged], allow_verified_trusted=False)
    assert len(sanitized) == 1
    assert sanitized[0].trust == "unknown"
    assert sanitized[0].verified is False
