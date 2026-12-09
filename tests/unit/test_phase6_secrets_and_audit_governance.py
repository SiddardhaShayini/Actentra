"""Phase 6 Checkpoint 6: Secrets lifecycle, key rotation, retention, and audit export tests."""

from __future__ import annotations

import json
import time
from pathlib import Path
from typing import Any

import pytest

from actentra.boundary import Boundary
from actentra.secrets import SecretProvider, SecretsBroker, SecretsError
from actentra_core.audit_export import (
    AuditExportResult,
    AuditExportSink,
    JSONLFileAuditSink,
)
from actentra_core.checkpoints import (
    FileCheckpointAnchor,
    KeyRecord,
    KeyRing,
    SecurityProfile,
    generate_ed25519_keypair,
)
from actentra_core.identity import (
    CallerContext,
    EnterpriseRole,
    IdentitySecurityError,
    PrincipalType,
)
from actentra_core.observability import get_global_metrics
from actentra_core.policy import load_policy_yaml
from actentra_core.receipts import ReceiptStore
from actentra_gateway.services import AppServices, ExecutorRegistry

_POLICY_YAML = """
version: 1
policy_id: "audit-gov-policy"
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


class _StubSecretProvider(SecretProvider):
    def __init__(self, data: dict[str, str]) -> None:
        self._data = dict(data)

    def get_secret(self, name: str) -> str:
        if name not in self._data:
            raise SecretsError(f"Not found: {name}")
        return self._data[name]

    def list_names(self) -> tuple[str, ...]:
        return tuple(sorted(self._data.keys()))


class _FailingAuditSink(AuditExportSink):
    def export_events(self, events: list[dict[str, Any]]) -> AuditExportResult:
        raise OSError("SIEM connection refused")


def _make_services(tmp_path: Path) -> AppServices:
    db_path = tmp_path / "audit_gov.db"
    policy = load_policy_yaml(_POLICY_YAML)
    reg = ExecutorRegistry()
    reg.register("fs", lambda tool, verb, resource, params: {"ok": True})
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
    anchor = FileCheckpointAnchor(tmp_path / "anchor")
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


def _role_caller(
    principal_id: str,
    role: EnterpriseRole,
    *,
    tenant_id: str = "tenant-a",
) -> CallerContext:
    return CallerContext(
        principal_type=PrincipalType.HUMAN_OPERATOR,
        principal_id=principal_id,
        authenticated=True,
        trust_domain="enterprise",
        scopes=(),
        allowed_agents=(principal_id, "agent-1"),
        authenticated_principal_id=principal_id,
        tenant_id=tenant_id,
        roles=(role.value,),
    )


def test_secrets_broker_ttl_revocation_rotation_and_scoping() -> None:
    ext = _StubSecretProvider({"vault_key": "ext-val-999"})
    broker = SecretsBroker(external_provider=ext)

    meta1 = broker.set_secret(
        "api_token",
        "super-secret-value-1",
        persist=False,
        tenant_id="tenant-a",
        ttl_seconds=60.0,
        allowed_tools=("http",),
    )
    assert meta1.version == 1
    assert (
        broker.get_secret("api_token", tenant_id="tenant-a", tool="http")
        == "super-secret-value-1"
    )
    assert broker.redact("leaked super-secret-value-1 here") == "leaked [REDACTED] here"
    assert "super-secret-value-1" not in str(broker.get_metadata("api_token"))

    # Wrong tenant or wrong tool fails closed
    with pytest.raises(SecretsError, match="not authorized for tenant"):
        broker.get_secret("api_token", tenant_id="tenant-b", tool="http")
    with pytest.raises(SecretsError, match="not authorized for tool"):
        broker.get_secret("api_token", tenant_id="tenant-a", tool="fs")

    # Expired credential fails closed
    with pytest.raises(SecretsError, match="expired"):
        broker.get_secret("api_token", tenant_id="tenant-a", at_time=time.time() + 120.0)

    # Rotation increments version and updates value
    meta2 = broker.rotate_secret("api_token", "super-secret-value-2", persist=False)
    assert meta2.version == 2
    assert (
        broker.get_secret("api_token", tenant_id="tenant-a", tool="http")
        == "super-secret-value-2"
    )

    # Revocation fails closed
    assert broker.revoke_secret("api_token") is True
    with pytest.raises(SecretsError, match="revoked"):
        broker.get_secret("api_token", tenant_id="tenant-a")

    # External provider fallback works without mandatory vault
    assert broker.get_secret("vault_key") == "ext-val-999"


def test_key_rotation_and_revocation_audited(tmp_path: Path) -> None:
    services = _make_services(tmp_path)
    sec_admin = _role_caller("sec-1", EnterpriseRole.SECURITY_ADMIN)
    auditor = _role_caller("aud-1", EnterpriseRole.AUDITOR)

    _, pub2 = generate_ed25519_keypair()
    with pytest.raises(IdentitySecurityError, match="lacks 'keys:rotate' scope"):
        services.rotate_signing_key(new_key_id="k2", public_key_pem=pub2, caller_context=auditor)

    manifest = services.rotate_signing_key(
        new_key_id="k2", public_key_pem=pub2, caller_context=sec_admin
    )
    statuses = {k["key_id"]: k["status"] for k in manifest["keys"]}
    assert statuses["k1"] == "retired"
    assert statuses["k2"] == "active"

    manifest2 = services.revoke_signing_key(
        key_id="k1", reason="routine_retirement", caller_context=sec_admin
    )
    statuses2 = {k["key_id"]: k["status"] for k in manifest2["keys"]}
    assert statuses2["k1"] == "revoked"


def test_tenant_scoped_audit_export_retention_and_nonblocking_siem_sink(
    tmp_path: Path,
) -> None:
    services = _make_services(tmp_path)
    dev_a = _role_caller("dev-a", EnterpriseRole.DEVELOPER, tenant_id="tenant-a")
    dev_b = _role_caller("dev-b", EnterpriseRole.DEVELOPER, tenant_id="tenant-b")
    aud_a = _role_caller("aud-a", EnterpriseRole.AUDITOR, tenant_id="tenant-a")
    sec_a = _role_caller("sec-a", EnterpriseRole.SECURITY_ADMIN, tenant_id="tenant-a")

    services.submit_crossing(
        {
            "tool": "fs",
            "verb": "read",
            "resource": f"path:{tmp_path / 'workspace' / 'a.txt'}",
            "session_id": "sa",
            "agent_id": "agent-1",
        },
        execute=False,
        caller_context=dev_a,
    )
    services.submit_crossing(
        {
            "tool": "fs",
            "verb": "read",
            "resource": f"path:{tmp_path / 'workspace' / 'b.txt'}",
            "session_id": "sb",
            "agent_id": "agent-1",
        },
        execute=False,
        caller_context=dev_b,
    )

    # Tenant-scoped audit bundle export contains only tenant-a receipts
    bundle_a = services.export_audit_bundle(caller_context=aud_a)
    assert bundle_a["tenant_id"] == "tenant-a"
    assert len(bundle_a["receipts"]) >= 1
    assert all(r.get("tenant_id") == "tenant-a" for r in bundle_a["receipts"])

    # Admin audit trail recorded the export access
    events = services.list_admin_audit_events(action="audit:export", caller_context=aud_a)
    assert len(events) == 1

    # Retention policy blocks premature purge and legal hold
    services.set_retention_policy(
        min_retention_days=180, legal_hold=True, caller_context=sec_a
    )
    allowed, reason = services.boundary.receipt_store.check_retention_allows_purge(
        "tenant-a", record_age_days=200.0
    )
    assert allowed is False
    assert "Legal hold" in reason

    # JSONL sink exports cleanly; failing sink never raises or alters execution
    jsonl_path = tmp_path / "siem" / "audit.jsonl"
    sink = JSONLFileAuditSink(jsonl_path)
    res_ok = services.export_audit_to_sink(sink, caller_context=aud_a)
    assert res_ok["ok"] is True
    assert res_ok["delivered"] >= 1
    lines = jsonl_path.read_text(encoding="utf-8").strip().splitlines()
    assert json.loads(lines[0])["tenant_id"] == "tenant-a"

    before_failed = get_global_metrics().get_counter("audit_exports_failed")
    res_fail = services.export_audit_to_sink(_FailingAuditSink(), caller_context=aud_a)
    assert res_fail["ok"] is False
    assert get_global_metrics().get_counter("audit_exports_failed") == before_failed + 1
