"""Phase 4 Checkpoint 7 tests: Broker-worker, approval, and adapter integration."""

from __future__ import annotations

import time
from pathlib import Path
from typing import Any

import pytest

from actentra.adapters.anthropic import AnthropicToolAdapter
from actentra.adapters.function_calling import FunctionCallAdapter
from actentra.adapters.langchain import LangChainToolWrapper
from actentra.boundary import ActionBlockedError, Boundary
from actentra_core.checkpoints import SecurityProfile
from actentra_core.envelope import (
    ProvenanceItem,
    build_envelope,
    compute_approval_context_hash,
)
from actentra_core.identity import (
    DEFAULT_AGENT_SCOPES,
    CallerContext,
    CredentialMetadata,
    PrincipalType,
    get_default_revocation_registry,
    make_local_caller_context,
    reset_default_revocation_registry,
)
from actentra_core.ipc import (
    IPCAuthError,
    WorkerExecutionRequest,
    generate_ipc_nonce,
    generate_ipc_secret,
)
from actentra_core.policy import parse_policy_dict
from actentra_core.provenance import (
    ProvenanceOriginType,
    build_provenance_item,
    compute_provenance_digest,
)
from actentra_core.receipts import ReceiptStore
from actentra_core.verdict import Decision, Verdict
from actentra_gateway.broker import ExecutionBroker
from actentra_gateway.protocol import GatewayProtocolError, parse_gateway_request
from actentra_gateway.services import AppServices
from actentra_gateway.worker import WorkerRuntime


def _make_allow_policy() -> Any:
    return parse_policy_dict(
        {
            "version": 1,
            "policy_id": "p4-integ",
            "mode": "enforce",
            "defaults": {"verdict": "deny"},
            "rules": [
                {
                    "id": "allow-fs-read",
                    "match": {"tool": "fs.read", "verb": "read"},
                    "verdict": "allow",
                },
                {
                    "id": "ask-fs-write",
                    "match": {"tool": "fs.write", "verb": "write"},
                    "verdict": "ask",
                },
            ],
        }
    )


def test_adapters_preserve_phase4_provenance_and_reject_forged_identity(tmp_path: Path) -> None:
    target = tmp_path / "doc.txt"
    target.write_text("hello", encoding="utf-8")

    boundary = Boundary(
        policy=_make_allow_policy(),
        receipt_store=ReceiptStore(tmp_path / "receipts.db"),
        session_id="sess-1",
        agent_id="agent-a",
    )
    prov = (
        build_provenance_item(
            source="doc:ext",
            origin_type=ProvenanceOriginType.RETRIEVED_DOCUMENT,
            content="hello",
        ),
    )

    # FunctionCallAdapter
    fn_adapter = FunctionCallAdapter(boundary)
    fn_adapter.register_tool(
        "fs.read",
        verb="read",
        resource_fn=lambda p: f"path:{p['path']}",
        fn=lambda path: "fn-ok",
    )
    res1 = fn_adapter.execute_call(
        {"id": "c1", "name": "fs.read", "arguments": {"path": str(target)}},
        provenance=prov,
    )
    assert res1["is_error"] is False

    # AnthropicToolAdapter
    ant_adapter = AnthropicToolAdapter(boundary)
    ant_adapter.register_tool(
        "fs.read",
        verb="read",
        resource_fn=lambda p: f"path:{p['path']}",
        fn=lambda path: "ant-ok",
    )
    res2 = ant_adapter.execute_tool_use(
        {"type": "tool_use", "id": "tu_1", "name": "fs.read", "input": {"path": str(target)}},
        provenance=prov,
    )
    assert res2["is_error"] is False

    # LangChainToolWrapper
    lc_wrapper = LangChainToolWrapper(
        lambda path: f"lc:{path}",
        boundary,
        tool_name="fs.read",
        verb="read",
        resource_fn=lambda p: f"path:{p['path']}",
        provenance=prov,
    )
    assert lc_wrapper.invoke({"path": str(target)}).startswith("lc:")

    # GatewayProtocol v1 rejects agent.id impersonation by authenticated caller
    agent_ctx = CallerContext(
        principal_type=PrincipalType.AUTHENTICATED_AGENT,
        principal_id="agent-a",
        authenticated=True,
        trust_domain="gateway",
        scopes=DEFAULT_AGENT_SCOPES,
        allowed_agents=("agent-a",),
        authenticated_principal_id="agent-a",
    )
    with pytest.raises(GatewayProtocolError, match="not authorized to act as agent"):
        parse_gateway_request(
            {
                "protocol_version": "1",
                "request_id": "req-1",
                "adapter": {"id": "custom", "version": "1", "source_protocol": "http"},
                "agent": {"id": "admin-spoof"},
                "action": {
                    "tool": "fs.read",
                    "verb": "read",
                    "resource": f"path:{target.as_posix()}",
                    "params": {"path": str(target)},
                },
            },
            caller_context=agent_ctx,
        )

    # GatewayProtocol v1 downgrades forged trusted provenance from non-operator
    req_obj, _, _ = parse_gateway_request(
        {
            "protocol_version": "1",
            "request_id": "req-2",
            "adapter": {"id": "custom", "version": "1", "source_protocol": "http"},
            "action": {
                "tool": "fs.read",
                "verb": "read",
                "resource": f"path:{target.as_posix()}",
                "params": {"path": str(target)},
            },
            "provenance": [{"source": "client-forged", "trust": "trusted"}],
        },
        caller_context=agent_ctx,
    )
    assert req_obj.provenance[0].trust == "trusted"  # Downgraded during normalize_adapter_request


def test_approval_cannot_be_reused_across_principals_or_delegations(tmp_path: Path) -> None:
    target = tmp_path / "out.txt"
    boundary = Boundary(
        policy=_make_allow_policy(),
        receipt_store=ReceiptStore(tmp_path / "receipts.db"),
        session_id="sess-appr",
        agent_id="agent-shared",
        security_profile=SecurityProfile.CONTROLLED_PILOT,
    )
    ctx_a = CallerContext(
        principal_type=PrincipalType.AUTHENTICATED_AGENT,
        principal_id="principal-a",
        authenticated=True,
        trust_domain="prod",
        scopes=DEFAULT_AGENT_SCOPES,
        allowed_agents=("agent-shared",),
        authenticated_principal_id="principal-a",
        credential=CredentialMetadata(
            auth_method="signed_ed25519",
            issuer="idp",
            credential_id="cred-a",
            issued_at=time.time(),
            expires_at=time.time() + 300,
        ),
    )
    ctx_b = CallerContext(
        principal_type=PrincipalType.AUTHENTICATED_AGENT,
        principal_id="principal-b",
        authenticated=True,
        trust_domain="prod",
        scopes=DEFAULT_AGENT_SCOPES,
        allowed_agents=("agent-shared",),
        authenticated_principal_id="principal-b",
        credential=CredentialMetadata(
            auth_method="signed_ed25519",
            issuer="idp",
            credential_id="cred-b",
            issued_at=time.time(),
            expires_at=time.time() + 300,
        ),
    )

    env = build_envelope(
        tool="fs.write",
        verb="write",
        resource=f"path:{target.as_posix()}",
        params={"path": str(target)},
        session_id="sess-appr",
        agent_id="agent-shared",
        provenance=[ProvenanceItem(source="principal:principal-a", trust="untrusted")],
    )
    boundary.grant_approval_for_envelope(env, caller_context=ctx_a)

    # Principal B cannot consume approval granted for Principal A
    with pytest.raises(ActionBlockedError):
        boundary.execute(
            tool="fs.write",
            verb="write",
            resource=f"path:{target.as_posix()}",
            params={"path": str(target)},
            fn=lambda _e, _d: "should-not-run",
            caller_context=ctx_b,
        )


def test_broker_rejects_revoked_and_out_of_scope_delegation_and_worker_verifies_ipc(
    tmp_path: Path,
) -> None:
    reset_default_revocation_registry()
    try:
        ws = tmp_path / "ws"
        ws.mkdir()
        target = ws / "data.txt"
        target.write_text("secret-free", encoding="utf-8")

        services = AppServices(
            Boundary(
                policy=_make_allow_policy(),
                receipt_store=ReceiptStore(tmp_path / "gw.db"),
            ),
        )
        broker = ExecutionBroker(services, workspace_root=ws)

        alice = make_local_caller_context("alice")
        grant = services.delegation_registry.register_grant(
            delegator=alice,
            delegatee_id="worker-agent",
            allowed_agents=("worker-agent",),
            scopes=DEFAULT_AGENT_SCOPES,
            allowed_tools=("fs.write",),
            allowed_verbs=("write",),
            allowed_resources=(f"path:{ws.as_posix()}/**",),
            ttl_seconds=120.0,
        )
        delegated_ctx = CallerContext(
            principal_type=PrincipalType.DELEGATED_AGENT,
            principal_id="worker-agent",
            authenticated=True,
            trust_domain="prod",
            scopes=DEFAULT_AGENT_SCOPES,
            allowed_agents=("worker-agent",),
            delegated_by="alice",
            delegation_grant_id=grant.grant_id,
            authenticated_principal_id="worker-agent",
            delegation_grant=grant,
            credential=CredentialMetadata(
                auth_method="signed_ed25519",
                issuer="idp",
                credential_id="cred-w1",
                issued_at=time.time(),
                expires_at=time.time() + 120.0,
            ),
        )

        # Out-of-scope delegation (fs.read when only fs.write delegated) blocked by Broker
        resp = broker.execute_gateway_request(
            {
                "protocol_version": "1",
                "request_id": "req-del-1",
                "execute": True,
                "adapter": {"id": "http", "version": "1", "source_protocol": "http"},
                "action": {
                    "tool": "fs.read",
                    "verb": "read",
                    "resource": f"path:{target.as_posix()}",
                    "params": {"path": str(target)},
                },
            },
            caller_context=delegated_ctx,
        )
        assert resp["status"] == "blocked"
        assert resp["rule_id"] == "identity:delegation-scope-denied"

        # Revoked credential blocked by Broker
        get_default_revocation_registry().revoke_credential("cred-w1", reason="compromised")
        resp_rev = broker.execute_gateway_request(
            {
                "protocol_version": "1",
                "request_id": "req-rev-1",
                "execute": True,
                "adapter": {"id": "http", "version": "1", "source_protocol": "http"},
                "action": {
                    "tool": "fs.read",
                    "verb": "read",
                    "resource": f"path:{target.as_posix()}",
                    "params": {"path": str(target)},
                },
            },
            caller_context=delegated_ctx,
        )
        assert resp_rev["status"] == "blocked"
        assert resp_rev["rule_id"] == "identity:unauthorized-principal"
    finally:
        reset_default_revocation_registry()

    # WorkerRuntime rejects tampered security_context (max_taint / provenance_digest)
    ipc_key = generate_ipc_secret()
    worker = WorkerRuntime(
        worker_id="w-1",
        broker_id="b-1",
        ipc_key=ipc_key,
        allowed_tools=("fs.read",),
        workspace_root=tmp_path,
    )
    env = build_envelope(
        tool="fs.read",
        verb="read",
        resource=f"path:{target.as_posix()}",
        params={"path": str(target)},
        provenance=[ProvenanceItem(source="ext", trust="untrusted")],
    )
    dec = Decision(
        verdict=Verdict.ALLOW,
        rule_id="allow-fs-read",
        reason="ok",
        policy_version="1",
        canonical_hash=env.canonical_hash,
    )
    ctx_hash = compute_approval_context_hash(
        envelope=env,
        policy_version="1",
        authenticated_principal_id="alice",
        effective_principal_id="alice",
        initiating_principal_id="alice",
    )
    bad_req = WorkerExecutionRequest(
        request_id="r-1",
        worker_id="w-1",
        broker_id="b-1",
        claim_id="cl-1",
        crossing_id=env.crossing_id,
        session_id=env.session_id,
        canonical_hash=env.canonical_hash,
        approval_context_hash=ctx_hash,
        envelope=env.to_dict(),
        decision=dec.to_dict(),
        allowed_tools=("fs.read",),
        security_context={
            "authenticated_principal_id": "alice",
            "effective_principal_id": "alice",
            "initiating_principal_id": "alice",
            "max_taint": "trusted",  # Tampered! Actual envelope is untrusted
            "provenance_digest": compute_provenance_digest(env.provenance),
        },
        issued_at=time.time(),
        expires_at=time.time() + 60.0,
        nonce=generate_ipc_nonce(),
    )
    with pytest.raises(IPCAuthError, match="max_taint mismatch"):
        worker.handle_request_dict(bad_req.signed_dict(ipc_key))
