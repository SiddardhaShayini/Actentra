"""Phase 6 Checkpoint 7: Observability bounds, correlation, and reliability recovery tests."""

from __future__ import annotations

from pathlib import Path

from actentra.boundary import Boundary
from actentra_core.checkpoints import (
    FileCheckpointAnchor,
    KeyRecord,
    KeyRing,
    SecurityProfile,
    generate_ed25519_keypair,
)
from actentra_core.envelope import build_envelope
from actentra_core.identity import CallerContext, EnterpriseRole, PrincipalType
from actentra_core.observability import (
    OperationalMetrics,
    emit_operational_event,
    generate_correlation_id,
)
from actentra_core.policy import load_policy_yaml
from actentra_core.receipts import ReceiptStore
from actentra_gateway.services import AppServices, ExecutorRegistry

_POLICY_YAML = """
version: 1
policy_id: "obs-rel-policy"
mode: "enforce"
defaults:
  verdict: "deny"
rules:
  - id: "allow-read"
    match:
      tool: "fs"
      verb: "read"
      resource: "path:**"
    verdict: "allow"
    reason: "Allow read"
"""


def _make_services(db_path: Path, anchor_dir: Path) -> AppServices:
    policy = load_policy_yaml(_POLICY_YAML)
    reg = ExecutorRegistry()
    _, pub_pem = generate_ed25519_keypair()
    key_ring = KeyRing(
        [
            KeyRecord(
                key_id="k1",
                public_key_pem=pub_pem,
                status="active",
                valid_from="2026-01-01T00:00:00Z",
            )
        ]
    )
    anchor = FileCheckpointAnchor(anchor_dir)
    boundary = Boundary(
        policy=policy,
        receipt_store=ReceiptStore(db_path),
        security_profile=SecurityProfile.CONTROLLED_PILOT,
    )
    return AppServices(
        boundary=boundary,
        executor_registry=reg,
        security_profile=SecurityProfile.CONTROLLED_PILOT,
        checkpoint_anchor=anchor,
        key_ring=key_ring,
    )


def test_metrics_cardinality_bounds_and_tenant_isolation() -> None:
    metrics = OperationalMetrics(max_counters=3, max_tenants=2, max_latency_ops=2)
    for i in range(10):
        metrics.increment(f"custom_metric_{i}")
    assert metrics.get_counter("_cardinality_overflow") == 7

    metrics.increment_tenant("tenant-a", "crossings", 3)
    metrics.increment_tenant("tenant-b", "crossings", 5)
    metrics.increment_tenant("tenant-c", "crossings", 2)  # exceeds max_tenants=2
    assert metrics.snapshot_for_tenant("tenant-a") == {"crossings": 3}
    assert metrics.snapshot_for_tenant("tenant-b") == {"crossings": 5}
    assert metrics.snapshot_for_tenant("tenant-c") == {}
    assert metrics.get_counter("_tenant_cardinality_overflow") == 2


def test_operational_event_scrubs_secrets_and_bounds_payloads() -> None:
    corr = generate_correlation_id()
    assert corr.startswith("corr_")
    ev = emit_operational_event(
        "auth.check",
        correlation_id=corr,
        tenant_id="tenant-a",
        api_key="sk-secret-12345",
        bearer="tok-xyz",
        oversized="A" * 2000,
    )
    assert ev["correlation_id"] == corr
    assert ev["details"]["api_key"] == "[REDACTED]"
    assert ev["details"]["bearer"] == "[REDACTED]"
    assert ev["details"]["oversized"].endswith("...[TRUNCATED]")
    assert len(ev["details"]["oversized"]) < 600


def test_health_and_metrics_hide_sensitive_paths_in_pilot(tmp_path: Path) -> None:
    services = _make_services(tmp_path / "obs.db", tmp_path / "anchor")
    op = CallerContext(
        principal_type=PrincipalType.HUMAN_OPERATOR,
        principal_id="op-1",
        authenticated=True,
        trust_domain="enterprise",
        authenticated_principal_id="op-1",
        tenant_id="tenant-a",
        roles=(EnterpriseRole.OPERATOR.value,),
    )
    health = services.get_health()
    assert health["status"] == "ok"
    assert health["ready"] is True
    assert health["deployment_ha_model"] == "single_node"

    m = services.get_metrics(caller_context=op)
    assert "database_path" not in m["storage"]
    assert m["tenant_id"] == "tenant-a"
    assert "security_ops" in m


def test_restart_recovery_preserves_unknown_outcomes_and_reconciles_inflight(
    tmp_path: Path,
) -> None:
    db_path = tmp_path / "crash.db"
    anchor_dir = tmp_path / "anchor"
    store = ReceiptStore(db_path)

    # Simulate an in-flight crossing left behind by a sudden broker/worker crash
    env = build_envelope(
        tool="fs",
        verb="read",
        resource=f"path:{tmp_path / 'workspace' / 'crash.txt'}",
        session_id="s-crash",
        agent_id="agent-1",
        idempotency_key="idem-crash-1",
        tenant_id="tenant-a",
    )
    store.create_action_lifecycle(
        crossing_id=env.crossing_id,
        session_id=env.session_id,
        principal_id="agent-1",
        canonical_hash=env.canonical_hash,
        idempotency_key="idem-crash-1",
        initial_state="created",
        tenant_id="tenant-a",
    )
    store.transition_action_state(env.crossing_id, "authorized", actor_id="policy")
    store.transition_action_state(env.crossing_id, "claimed", actor_id="broker")
    store.transition_action_state(env.crossing_id, "executing", actor_id="broker")
    store.register_idempotency_key(
        idempotency_key="idem-crash-1",
        principal_id="agent-1",
        canonical_hash=env.canonical_hash,
        tool="fs",
        verb="read",
        crossing_id=env.crossing_id,
    )

    # Restarting AppServices triggers automatic startup recovery
    restarted = _make_services(db_path, anchor_dir)
    lf = restarted.boundary.receipt_store.get_action_lifecycle(
        env.crossing_id, tenant_id="tenant-a"
    )
    assert lf is not None
    assert lf.current_state == "reconciliation_required"
    idemp = restarted.boundary.receipt_store.get_idempotency_record("agent-1", "idem-crash-1")
    assert idemp is not None
    assert idemp.status == "reconciliation_required"
