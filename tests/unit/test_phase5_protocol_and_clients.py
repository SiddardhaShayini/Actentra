"""Phase 5 tests for MCP Streamable HTTP and ActentraGatewayClient."""

from __future__ import annotations

import json
import threading
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

from actentra import ActentraGatewayClient, Boundary, ProvenanceItem, path_resource
from actentra_core.checkpoints import SecurityProfile
from actentra_core.identity import PrincipalType
from actentra_gateway import (
    MCPStreamableHTTPHandler,
    create_gateway_server,
)
from actentra_gateway.http_service import DeploymentMode
from actentra_gateway.services import ExecutorRegistry


def _make_server(
    tmp_path: Path,
    *,
    with_mcp: bool = False,
) -> tuple[Any, str, str, str, Path]:
    ws = (tmp_path / "ws").resolve()
    ws.mkdir(parents=True, exist_ok=True)
    (ws / "hello.txt").write_text("gateway-ok", encoding="utf-8")
    ws_prefix = path_resource(ws).removeprefix("path:")
    policy_yaml = f"""
version: 1
policy_id: phase5-http-test
mode: enforce
defaults:
  verdict: deny
  reason: "Default deny"
rules:
  - id: allow-fs-read
    match:
      tool: fs.read
      verb: read
      resource: "path:{ws_prefix}/**"
    verdict: allow
    reason: "Allow workspace read"
  - id: ask-fs-write
    match:
      tool: fs.write
      verb: write
      resource: "path:{ws_prefix}/**"
    verdict: ask
    reason: "Require approval for write"
"""
    boundary = Boundary.from_yaml(
        policy_yaml=policy_yaml,
        receipts_db=tmp_path / "gateway.db",
        workspace_root=ws,
    )
    registry = ExecutorRegistry()
    registry.register_fs(ws)

    token_alice = "alice-token-phase5"
    token_bob = "bob-token-phase5"
    token_principals = {
        token_alice: {
            "principal_id": "agent:alice",
            "principal_type": PrincipalType.AUTHENTICATED_AGENT,
            "scopes": ("crossings:propose", "crossings:execute"),
            "allowed_agents": ("agent:alice", "default-agent"),
        },
        token_bob: {
            "principal_id": "agent:bob",
            "principal_type": PrincipalType.AUTHENTICATED_AGENT,
            "scopes": ("crossings:propose", "crossings:execute"),
            "allowed_agents": ("agent:bob",),
        },
    }

    mcp_handler: MCPStreamableHTTPHandler | None = None
    if with_mcp:
        tool_defs: list[dict[str, Any]] = [
            {
                "name": "read_file",
                "description": "Read a workspace file",
                "inputSchema": {
                    "type": "object",
                    "required": ["path"],
                    "additionalProperties": False,
                    "properties": {"path": {"type": "string", "minLength": 1}},
                },
            },
            {
                "name": "delete_file",
                "description": "Delete a file",
                "inputSchema": {
                    "type": "object",
                    "required": ["path"],
                    "properties": {"path": {"type": "string"}},
                },
            },
        ]

        def mcp_forward(msg: dict[str, Any]) -> dict[str, Any]:
            method = msg.get("method")
            req_id = msg.get("id")
            if method == "initialize":
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {"protocolVersion": "2025-03-26", "capabilities": {}},
                }
            if method == "tools/list":
                return {"jsonrpc": "2.0", "id": req_id, "result": {"tools": tool_defs}}
            if method == "tools/call":
                p = msg["params"]
                if p["name"] == "read_file":
                    txt = (ws / p["arguments"]["path"]).read_text(encoding="utf-8")
                    return {
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "result": {"content": [{"type": "text", "text": txt}], "isError": False},
                    }
            return {"jsonrpc": "2.0", "id": req_id, "result": {}}

        mcp_handler = MCPStreamableHTTPHandler(boundary=boundary, forward=mcp_forward)

    server = create_gateway_server(
        boundary,
        host="127.0.0.1",
        port=0,
        executor_registry=registry,
        token_principals=token_principals,
        deployment_mode=DeploymentMode.LOCAL,
        security_profile=SecurityProfile.LOCAL_DEV,
        mcp_http_handler=mcp_handler,
    )
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    base_url = f"http://127.0.0.1:{server.server_port}"
    return server, base_url, token_alice, token_bob, ws


def _post_json(
    url: str,
    body: dict[str, Any],
    *,
    token: str,
    extra_headers: dict[str, str] | None = None,
) -> tuple[int, dict[str, Any], dict[str, str]]:
    headers = {
        "Content-Type": "application/json",
        "Authorization": f"Bearer {token}",
    }
    if extra_headers:
        headers.update(extra_headers)
    req = urllib.request.Request(
        url,
        data=json.dumps(body).encode("utf-8"),
        headers=headers,
        method="POST",
    )
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with opener.open(req, timeout=5.0) as resp:
            raw = resp.read().decode("utf-8")
            parsed = json.loads(raw) if raw else {}
            return resp.status, parsed, dict(resp.headers.items())
    except urllib.error.HTTPError as exc:
        raw = exc.read().decode("utf-8", errors="replace")
        parsed = json.loads(raw) if raw else {}
        return exc.code, parsed, dict(exc.headers.items())


def test_mcp_streamable_http_pinning_session_binding_and_controls(tmp_path: Path) -> None:
    server, base_url, token_alice, token_bob, ws = _make_server(tmp_path, with_mcp=True)
    hello_path = str(ws / "hello.txt")
    try:
        # 1. Initialize -> returns Mcp-Session-Id
        status, body, headers = _post_json(
            f"{base_url}/v1/mcp",
            {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
            token=token_alice,
        )
        assert status == 200
        sid = headers.get("Mcp-Session-Id")
        assert sid

        # 2. tools/list -> pins schemas
        status, body, _ = _post_json(
            f"{base_url}/v1/mcp",
            {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
            token=token_alice,
            extra_headers={"Mcp-Session-Id": sid},
        )
        assert status == 200
        assert len(body["result"]["tools"]) == 2

        # 3. Allowed tools/call
        status, body, _ = _post_json(
            f"{base_url}/v1/mcp",
            {
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {"name": "read_file", "arguments": {"path": hello_path}},
            },
            token=token_alice,
            extra_headers={"Mcp-Session-Id": sid},
        )
        assert status == 200
        assert body["result"]["isError"] is False, body
        assert body["result"]["content"][0]["text"] == "gateway-ok"

        # 4. Schema validation failure (-32602)
        status, body, _ = _post_json(
            f"{base_url}/v1/mcp",
            {
                "jsonrpc": "2.0",
                "id": 4,
                "method": "tools/call",
                "params": {"name": "read_file", "arguments": {"path": "hello.txt", "extra": 1}},
            },
            token=token_alice,
            extra_headers={"Mcp-Session-Id": sid},
        )
        assert status == 200
        assert body["error"]["code"] == -32602

        # 5. Policy denial -> isError: True
        status, body, _ = _post_json(
            f"{base_url}/v1/mcp",
            {
                "jsonrpc": "2.0",
                "id": 5,
                "method": "tools/call",
                "params": {"name": "delete_file", "arguments": {"path": hello_path}},
            },
            token=token_alice,
            extra_headers={"Mcp-Session-Id": sid},
        )
        assert status == 200
        assert "result" in body, body
        assert body["result"]["isError"] is True

        # 6. Disallowed unmediated method -> -32601
        status, body, _ = _post_json(
            f"{base_url}/v1/mcp",
            {"jsonrpc": "2.0", "id": 6, "method": "sampling/createMessage", "params": {}},
            token=token_alice,
            extra_headers={"Mcp-Session-Id": sid},
        )
        assert status == 200
        assert body["error"]["code"] == -32601

        # 7. Cross-session principal confusion rejected with 403
        status, body, _ = _post_json(
            f"{base_url}/v1/mcp",
            {"jsonrpc": "2.0", "id": 7, "method": "tools/list", "params": {}},
            token=token_bob,
            extra_headers={"Mcp-Session-Id": sid},
        )
        assert status == 403

        # 8. DELETE /v1/mcp by owner terminates session
        del_req = urllib.request.Request(
            f"{base_url}/v1/mcp",
            headers={"Authorization": f"Bearer {token_alice}", "Mcp-Session-Id": sid},
            method="DELETE",
        )
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        with opener.open(del_req, timeout=5.0) as resp:
            assert resp.status == 200
    finally:
        server.shutdown()
        server.server_close()


def test_python_gateway_client_outcomes_and_transport_unknown(tmp_path: Path) -> None:
    server, base_url, token_alice, _token_bob, ws = _make_server(tmp_path, with_mcp=False)
    try:
        client = ActentraGatewayClient(base_url, bearer_token=token_alice)

        # 1. Permitted read
        res_ok = client.execute(
            tool="fs.read",
            verb="read",
            resource=path_resource("hello.txt", workspace_root=ws),
            params={"path": "hello.txt"},
            agent_id="agent:alice",
            provenance=[ProvenanceItem(source="client-claimed", trust="trusted")],
        )
        assert res_ok.is_success
        assert res_ok.status == "success"
        assert res_ok.receipt_ref

        # 2. Approval required (write)
        res_ask = client.execute(
            tool="fs.write",
            verb="write",
            resource=path_resource("out.txt", workspace_root=ws),
            params={"path": "out.txt", "content": "hi"},
            agent_id="agent:alice",
        )
        assert res_ask.is_blocked
        assert res_ask.status == "approval_required"
        assert res_ask.executed is False

        # 3. Policy blocked (delete)
        res_deny = client.execute(
            tool="fs.delete",
            verb="delete",
            resource=path_resource("hello.txt", workspace_root=ws),
            params={"path": "hello.txt"},
            agent_id="agent:alice",
        )
        assert res_deny.is_blocked
        assert res_deny.status == "blocked"
        assert res_deny.executed is False

        # 4. Identity impersonation rejected
        res_imp = client.execute(
            tool="fs.read",
            verb="read",
            resource=path_resource("hello.txt", workspace_root=ws),
            params={"path": "hello.txt"},
            agent_id="agent:bob",
        )
        assert res_imp.is_blocked
        assert res_imp.error is not None
        assert "not authorized to act as agent" in res_imp.error

        # 5. Transport interruption when execute=True -> unknown
        dead_client = ActentraGatewayClient(
            "http://127.0.0.1:1", bearer_token=token_alice, timeout=0.5
        )
        res_unk = dead_client.execute(
            tool="fs.write",
            verb="write",
            resource=path_resource("out.txt", workspace_root=ws),
            params={"path": "out.txt", "content": "hi"},
            execute=True,
        )
        assert res_unk.is_unknown
        assert res_unk.status == "unknown"
        assert res_unk.executed is False
        assert res_unk.outcome is not None
        assert res_unk.outcome["reason"] == "transport_interrupted"
    finally:
        server.shutdown()
        server.server_close()
