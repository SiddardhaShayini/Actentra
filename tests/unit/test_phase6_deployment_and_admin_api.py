"""Phase 6 Checkpoint 8: Deployment config validation and /v1/admin/* API tests."""

from __future__ import annotations

import http.client
import json
import threading
from pathlib import Path
from typing import Any

import pytest

from actentra.boundary import Boundary
from actentra_core.checkpoints import (
    FileCheckpointAnchor,
    KeyRecord,
    KeyRing,
    SecurityProfile,
    generate_ed25519_keypair,
)
from actentra_core.config import (
    ConfigValidationError,
    DeploymentProfile,
    EnterpriseConfig,
    validate_startup_config,
)
from actentra_core.identity import EnterpriseRole, PrincipalType
from actentra_core.policy import load_policy_yaml
from actentra_core.receipts import ReceiptStore
from actentra_gateway.http_service import create_gateway_server
from actentra_gateway.services import ExecutorRegistry

_POLICY_YAML = """
version: 1
policy_id: "admin-api-policy"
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


def test_startup_config_validation_and_downgrade_prevention() -> None:
    # Local dev succeeds
    dev_cfg = EnterpriseConfig(
        deployment_profile=DeploymentProfile.LOCAL_DEV,
        security_profile=SecurityProfile.LOCAL_DEV,
        require_auth=False,
        require_tls=False,
    )
    assert validate_startup_config(dev_cfg).deployment_profile == DeploymentProfile.LOCAL_DEV

    # Production requires isolated_broker, auth, non-local_dev profile, and TLS on non-loopback
    with pytest.raises(ConfigValidationError, match="require_auth=True"):
        validate_startup_config(
            EnterpriseConfig(
                deployment_profile=DeploymentProfile.CONTROLLED_PILOT,
                security_profile=SecurityProfile.CONTROLLED_PILOT,
                require_auth=False,
            )
        )
    with pytest.raises(ConfigValidationError, match="require_tls=True"):
        validate_startup_config(
            EnterpriseConfig(
                deployment_profile=DeploymentProfile.CONTROLLED_PILOT,
                security_profile=SecurityProfile.CONTROLLED_PILOT,
                bind_host="0.0.0.0",
                require_tls=False,
            )
        )
    with pytest.raises(ConfigValidationError, match="isolated_broker=True"):
        validate_startup_config(
            EnterpriseConfig(
                deployment_profile=DeploymentProfile.EXTERNAL_PRODUCTION,
                security_profile=SecurityProfile.EXTERNAL_PRODUCTION,
                isolated_broker=False,
            )
        )

    # Silent downgrade blocked
    with pytest.raises(ConfigValidationError, match="downgrade blocked"):
        validate_startup_config(
            EnterpriseConfig(
                deployment_profile=DeploymentProfile.CONTROLLED_PILOT,
                security_profile=SecurityProfile.CONTROLLED_PILOT,
            ),
            previous_profile=DeploymentProfile.EXTERNAL_PRODUCTION,
        )


def _http_json(
    port: int,
    path: str,
    *,
    method: str = "GET",
    token: str,
    body: dict[str, Any] | None = None,
) -> tuple[int, dict[str, Any]]:
    data = json.dumps(body).encode("utf-8") if body is not None else None
    headers = {"Authorization": f"Bearer {token}", "Content-Type": "application/json"}
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5.0)
    try:
        conn.request(method, path, body=data, headers=headers)
        resp = conn.getresponse()
        raw = resp.read().decode("utf-8")
        return resp.status, json.loads(raw) if raw else {}
    finally:
        conn.close()


def test_admin_http_endpoints_enforce_rbac_and_tenant_scope(tmp_path: Path) -> None:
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
    anchor = FileCheckpointAnchor(tmp_path / "anchor")
    boundary = Boundary(
        policy=policy,
        receipt_store=ReceiptStore(tmp_path / "http_admin.db"),
        security_profile=SecurityProfile.CONTROLLED_PILOT,
    )
    org_tok = "tok-org-1"
    pol_tok = "tok-pol-1"
    sec_tok = "tok-sec-1"
    aud_tok = "tok-aud-1"
    token_principals: dict[str, Any] = {
        org_tok: {
            "principal_id": "org-1",
            "principal_type": PrincipalType.HUMAN_OPERATOR.value,
            "tenant_id": "tenant-a",
            "roles": [EnterpriseRole.ORG_ADMIN.value],
            "scopes": [],
        },
        pol_tok: {
            "principal_id": "pol-1",
            "principal_type": PrincipalType.HUMAN_OPERATOR.value,
            "tenant_id": "tenant-a",
            "roles": [EnterpriseRole.POLICY_ADMIN.value],
            "scopes": [],
        },
        sec_tok: {
            "principal_id": "sec-1",
            "principal_type": PrincipalType.HUMAN_OPERATOR.value,
            "tenant_id": "tenant-a",
            "roles": [EnterpriseRole.SECURITY_ADMIN.value],
            "scopes": [],
        },
        aud_tok: {
            "principal_id": "aud-1",
            "principal_type": PrincipalType.HUMAN_OPERATOR.value,
            "tenant_id": "tenant-a",
            "roles": [EnterpriseRole.AUDITOR.value],
            "scopes": [],
        },
    }
    server = create_gateway_server(
        boundary,
        host="127.0.0.1",
        port=0,
        executor_registry=reg,
        security_profile=SecurityProfile.CONTROLLED_PILOT,
        checkpoint_anchor=anchor,
        key_ring=key_ring,
        token_principals=token_principals,
    )
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    port = int(server.server_address[1])

    try:
        # Auditor cannot assign roles or create policy drafts
        code, _ = _http_json(
            port,
            "/v1/admin/roles",
            method="POST",
            token=aud_tok,
            body={"principal_id": "carol", "role": "operator"},
        )
        assert code == 403

        # Org admin assigns role
        code, role_resp = _http_json(
            port,
            "/v1/admin/roles",
            method="POST",
            token=org_tok,
            body={"principal_id": "carol", "role": "operator"},
        )
        assert code == 201
        assert role_resp["tenant_id"] == "tenant-a"

        # Policy lifecycle over HTTP: draft -> validate -> submit -> approve -> activate
        code, draft = _http_json(
            port,
            "/v1/admin/policies/draft",
            method="POST",
            token=pol_tok,
            body={"yaml_text": _POLICY_YAML},
        )
        assert code == 201
        vid = draft["version_id"]

        code, _ = _http_json(
            port, f"/v1/admin/policies/{vid}/validate", method="POST", token=pol_tok, body={}
        )
        assert code == 200
        code, _ = _http_json(
            port, f"/v1/admin/policies/{vid}/submit", method="POST", token=pol_tok, body={}
        )
        assert code == 200
        code, _ = _http_json(
            port, f"/v1/admin/policies/{vid}/approve", method="POST", token=sec_tok, body={}
        )
        assert code == 200
        code, act = _http_json(
            port, f"/v1/admin/policies/{vid}/activate", method="POST", token=sec_tok, body={}
        )
        assert code == 200
        assert act["status"] == "active"

        # Auditor reads admin audit trail
        code, audit = _http_json(port, "/v1/admin/audit", token=aud_tok)
        assert code == 200
        assert len(audit["events"]) >= 4
    finally:
        server.shutdown()
        server.server_close()
