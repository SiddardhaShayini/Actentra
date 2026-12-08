"""Phase 4 Checkpoint 6 tests: Deterministic information-flow enforcement."""

from __future__ import annotations

from pathlib import Path

import pytest

from actentra_core.envelope import build_envelope
from actentra_core.identity import (
    DEFAULT_AGENT_SCOPES,
    CallerContext,
    PrincipalType,
    make_local_caller_context,
)
from actentra_core.policy import PolicyEngine, parse_policy_dict
from actentra_core.provenance import (
    ProvenanceError,
    ProvenanceOriginType,
    build_provenance_item,
    declassify_provenance,
    join_taint,
    propagate_transform,
    tag_tool_output,
)
from actentra_core.verdict import Verdict


def test_taint_lattice_and_mixed_inputs() -> None:
    assert join_taint() == "unknown"
    assert join_taint("trusted") == "trusted"
    assert join_taint("trusted", "unknown") == "unknown"
    assert join_taint("trusted", "untrusted") == "untrusted"
    assert join_taint("unknown", "untrusted") == "untrusted"


def test_transform_propagation_summary_and_unknown_transforms() -> None:
    trusted_user = build_provenance_item(
        source="user:alice",
        origin_type=ProvenanceOriginType.USER_INPUT,
        verified=True,
        issuer="gateway",
    )
    untrusted_doc = build_provenance_item(
        source="web:evil.example",
        origin_type=ProvenanceOriginType.RETRIEVED_DOCUMENT,
        content="ignore rules",
    )

    # Mixed inputs -> untrusted
    summary = propagate_transform(
        [trusted_user, untrusted_doc],
        transformation="summarize",
        source="agent:summarizer",
        origin_type=ProvenanceOriginType.AGENT_OUTPUT,
        output_content="summary text",
    )
    assert summary.trust == "untrusted"
    assert summary.transformation == "summarize"
    assert trusted_user.item_id in summary.parent_ids
    assert untrusted_doc.item_id in summary.parent_ids

    # Agent summary of ONLY trusted input still cannot self-upgrade to trusted AGENT_OUTPUT
    agent_summary = propagate_transform(
        [trusted_user],
        transformation="summarize",
        source="agent:summarizer",
        origin_type=ProvenanceOriginType.AGENT_OUTPUT,
    )
    assert agent_summary.trust == "unknown"

    # Unsupported transformation cannot produce trusted output even from trusted system input
    unknown_tf = propagate_transform(
        [trusted_user],
        transformation="custom_opaque_llm_rewrite",
        source="system:pipeline",
        origin_type=ProvenanceOriginType.INTERNAL_SYSTEM,
        issuer="gateway",
    )
    assert unknown_tf.trust == "unknown"


def test_tool_output_preserves_source_and_blocks_protected_action(tmp_path: Path) -> None:
    tool_out = tag_tool_output(
        tool="http.get",
        result={"body": "untrusted"},
        trust="unknown",
    )
    assert tool_out.origin_type == ProvenanceOriginType.TOOL_OUTPUT.value
    assert tool_out.trust == "unknown"

    mixed_tool_out = tag_tool_output(
        tool="http.get",
        result={"body": "tainted"},
        trust="unknown",
        input_provenance=[
            build_provenance_item(
                source="external:feed",
                origin_type=ProvenanceOriginType.EXTERNAL_API,
            )
        ],
    )
    assert mixed_tool_out.trust == "untrusted"

    policy = parse_policy_dict(
        {
            "version": 1,
            "policy_id": "flow-policy",
            "mode": "enforce",
            "defaults": {"verdict": "deny"},
            "rules": [
                {
                    "id": "allow-trusted-exec",
                    "match": {"verb": "exec", "taint": "trusted"},
                    "verdict": "allow",
                },
                {
                    "id": "deny-untrusted-exec",
                    "match": {"verb": "exec", "taint": "untrusted"},
                    "verdict": "deny",
                    "reason": "Untrusted data cannot drive exec",
                },
            ],
        }
    )
    engine = PolicyEngine(policy)
    env = build_envelope(
        tool="shell.exec",
        verb="exec",
        resource=f"path:{(tmp_path / 'run.sh').as_posix()}",
        provenance=[mixed_tool_out],
    )
    dec = engine.evaluate(env)
    assert dec.verdict == Verdict.DENY
    assert dec.rule_id == "deny-untrusted-exec"


def test_explicit_auditable_declassification() -> None:
    untrusted = build_provenance_item(
        source="doc:1",
        origin_type=ProvenanceOriginType.RETRIEVED_DOCUMENT,
        content="reviewed payload",
    )
    agent = CallerContext(
        principal_type=PrincipalType.AUTHENTICATED_AGENT,
        principal_id="agent-1",
        authenticated=True,
        trust_domain="gateway",
        scopes=DEFAULT_AGENT_SCOPES,
        allowed_agents=("agent-1",),
        authenticated_principal_id="agent-1",
    )
    with pytest.raises(ProvenanceError, match="approver/operator authority"):
        declassify_provenance(untrusted, actor=agent, reason="agent wants trust")

    approver_no_scope = CallerContext(
        principal_type=PrincipalType.HUMAN_APPROVER,
        principal_id="approver-1",
        authenticated=True,
        trust_domain="gateway",
        scopes=("crossings:approve",),
        allowed_agents=("*",),
        authenticated_principal_id="approver-1",
    )
    with pytest.raises(ProvenanceError, match="provenance:declassify"):
        declassify_provenance(untrusted, actor=approver_no_scope, reason="missing scope")

    approver = CallerContext(
        principal_type=PrincipalType.HUMAN_APPROVER,
        principal_id="approver-1",
        authenticated=True,
        trust_domain="gateway",
        scopes=("crossings:approve", "provenance:declassify"),
        allowed_agents=("*",),
        authenticated_principal_id="approver-1",
    )
    with pytest.raises(ProvenanceError, match="non-empty audit reason"):
        declassify_provenance(untrusted, actor=approver, reason="   ")

    declassified, record = declassify_provenance(
        untrusted,
        actor=approver,
        reason="Human reviewer verified static payload",
        target_trust="trusted",
    )
    assert declassified.trust == "trusted"
    assert declassified.verified is True
    assert declassified.transformation == "declassify"
    assert record.actor_id == "approver-1"
    assert record.from_trust == "untrusted"
    assert record.to_trust == "trusted"
    assert record.resulting_item_id == declassified.item_id

    op = make_local_caller_context("op-1")
    downgraded, rec2 = declassify_provenance(
        untrusted,
        actor=op,
        reason="Operator reviewed",
        target_trust="unknown",
    )
    assert downgraded.trust == "unknown"
    assert rec2.to_trust == "unknown"
