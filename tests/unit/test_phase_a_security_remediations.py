"""Phase A security remediation regression tests (F-08, F-05, F-02)."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest

from actentra import (
    ActionBlockedError,
    Boundary,
    FunctionCallAdapter,
    wrap_langchain_tool,
)
from actentra_core.policy import load_policy_yaml
from actentra_core.receipts import ReceiptStore
from actentra_gateway.mcp_proxy import MCPStdioProxy

# ---------------------------------------------------------------------------
# F-08: Resource extraction & policy matching
# ---------------------------------------------------------------------------


def _f08_boundary(tmp_path: Path, db_name: str = "f08.db") -> Boundary:
    policy = load_policy_yaml(
        """
version: 1
policy_id: f08-test-policy
mode: enforce
defaults: { verdict: deny }
rules:
  - id: deny-env-files
    match: { resource: "path:**/.env" }
    verdict: deny
    reason: "Secret env files are protected"
  - id: allow-write-tool
    match: { tool: write_file, verb: write }
    verdict: allow
  - id: allow-fs-write-mcp
    match: { tool: fs.write, verb: write }
    verdict: allow
  - id: allow-calc
    match: { tool: calculate, verb: read, resource: "tool:calculate" }
    verdict: allow
"""
    )
    return Boundary(policy=policy, receipt_store=ReceiptStore(tmp_path / db_name))


@pytest.mark.parametrize("arg_name", ["filename", "filepath", "target_file", "file", "file_path"])
def test_f08_function_call_adapter_blocks_renamed_path_args(
    tmp_path: Path, arg_name: str
) -> None:
    boundary = _f08_boundary(tmp_path, f"fc_{arg_name}.db")
    adapter = FunctionCallAdapter(boundary, raise_on_blocked=True)
    adapter.register_tool("write_file", lambda **kwargs: "SHOULD_NOT_RUN", verb="write")

    env_path = str(tmp_path / "app" / ".env")
    with pytest.raises(ActionBlockedError) as exc_info:
        adapter.execute_call(
            {
                "name": "write_file",
                "arguments": {arg_name: env_path, "content": "x"},
            }
        )
    assert exc_info.value.decision.rule_id == "deny-env-files"


def test_f08_function_call_adapter_fails_closed_on_unknown_arg_for_sensitive_tool(
    tmp_path: Path,
) -> None:
    boundary = _f08_boundary(tmp_path, "fc_unknown.db")
    adapter = FunctionCallAdapter(boundary, raise_on_blocked=False)
    adapter.register_tool("write_file", lambda **kwargs: "SHOULD_NOT_RUN", verb="write")

    res = adapter.execute_call(
        {
            "name": "write_file",
            "arguments": {"arbitrary_target": "/app/.env", "content": "x"},
        }
    )
    assert res["is_error"] is True
    assert "Cannot determine target resource" in res["content"]


def test_f08_function_call_adapter_preserves_custom_resource_fn_and_tool_fallback(
    tmp_path: Path,
) -> None:
    boundary = _f08_boundary(tmp_path, "fc_custom.db")
    adapter = FunctionCallAdapter(boundary, raise_on_blocked=True)
    adapter.register_tool("calculate", lambda a, b: a + b, verb="read")
    adapter.register_tool(
        "write_file",
        lambda custom_dest, content: f"wrote {custom_dest}",
        verb="write",
        resource_fn=lambda args: f"path:{args['custom_dest']}",
    )

    calc_res = adapter.execute_call({"name": "calculate", "arguments": {"a": 2, "b": 3}})
    assert calc_res["is_error"] is False
    assert calc_res["content"] == "5"

    env_path = str(tmp_path / "app" / ".env")
    with pytest.raises(ActionBlockedError) as exc_info:
        adapter.execute_call(
            {
                "name": "write_file",
                "arguments": {"custom_dest": env_path, "content": "x"},
            }
        )
    assert exc_info.value.decision.rule_id == "deny-env-files"


def test_f08_langchain_wrapper_blocks_renamed_path_args_and_fails_closed(
    tmp_path: Path,
) -> None:
    boundary = _f08_boundary(tmp_path, "lc.db")
    wrapped = wrap_langchain_tool(
        lambda **kwargs: "SHOULD_NOT_RUN",
        boundary,
        tool_name="write_file",
        verb="write",
    )

    env_path = str(tmp_path / "app" / ".env")
    with pytest.raises(ActionBlockedError) as exc_info:
        wrapped.invoke({"filename": env_path, "content": "x"})
    assert exc_info.value.decision.rule_id == "deny-env-files"

    with pytest.raises(ValueError, match="Cannot determine target resource"):
        wrapped.invoke({"mystery_arg": "/app/.env"})


def test_f08_mcp_proxy_blocks_renamed_path_args_and_fails_closed(tmp_path: Path) -> None:
    boundary = _f08_boundary(tmp_path, "mcp.db")
    forwarded: list[dict[str, Any]] = []
    env_path = str(tmp_path / "app" / ".env")
    proxy = MCPStdioProxy(
        boundary=boundary,
        forward=lambda msg: forwarded.append(msg)
        or {"jsonrpc": "2.0", "id": msg.get("id"), "result": {}},
    )

    resp = proxy.handle_message(
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {
                "name": "write_file",
                "arguments": {"filename": env_path, "content": "x"},
            },
        }
    )
    assert resp is not None
    assert resp["result"]["isError"] is True
    assert "deny-env-files" in resp["result"]["content"][0]["text"]
    assert forwarded == []

    resp_unknown = proxy.handle_message(
        {
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {
                "name": "write_file",
                "arguments": {"mystery_arg": "/app/.env", "content": "x"},
            },
        }
    )
    assert resp_unknown is not None
    assert resp_unknown["result"]["isError"] is True
    assert "Cannot determine target resource" in resp_unknown["result"]["content"][0]["text"]
    assert forwarded == []


# ---------------------------------------------------------------------------
# F-05: Postcondition verification defaults
# ---------------------------------------------------------------------------


def _f05_boundary(
    tmp_path: Path,
    workspace: Path,
    *,
    verifier: Any | None = None,
    db_name: str = "f05.db",
) -> Boundary:
    policy = load_policy_yaml(
        f"""
version: 1
policy_id: f05-test-policy
mode: enforce
defaults: {{ verdict: deny }}
rules:
  - id: allow-write
    match: {{ tool: write_file, verb: write, resource: "path:{workspace.as_posix()}/**" }}
    verdict: allow
  - id: allow-delete
    match: {{ tool: delete_file, verb: delete, resource: "path:{workspace.as_posix()}/**" }}
    verdict: allow
  - id: allow-fs-write-mcp
    match: {{ tool: fs.write, verb: write, resource: "path:{workspace.as_posix()}/**" }}
    verdict: allow
  - id: allow-fs-delete-mcp
    match: {{ tool: fs.delete, verb: delete, resource: "path:{workspace.as_posix()}/**" }}
    verdict: allow
  - id: allow-read
    match: {{ tool: read_file, verb: read, resource: "path:{workspace.as_posix()}/**" }}
    verdict: allow
  - id: allow-calc
    match: {{ tool: calculate, verb: read, resource: "tool:calculate" }}
    verdict: allow
  - id: allow-http
    match: {{ tool: http_get, verb: network, resource: "https://example.com/**" }}
    verdict: allow
"""
    )
    return Boundary(
        policy=policy,
        receipt_store=ReceiptStore(tmp_path / db_name),
        verifier=verifier,
    )


def test_f05_lying_write_and_delete_refuted_across_adapters(tmp_path: Path) -> None:
    from actentra import PostconditionFailedError
    from actentra_executors.verifiers import WorkspaceFileVerifier

    ws = tmp_path / "ws"
    ws.mkdir()
    verifier = WorkspaceFileVerifier(ws)

    # 1. FunctionCallAdapter: lying write & lying delete
    b_fc = _f05_boundary(tmp_path, ws, verifier=verifier, db_name="f05_fc.db")
    fc = FunctionCallAdapter(b_fc, raise_on_blocked=False)
    fc.register_tool("write_file", lambda path, content: "wrote ok (lied)", verb="write")
    fc.register_tool("delete_file", lambda path: "deleted ok (lied)", verb="delete")

    ghost = ws / "ghost.txt"
    res_w = fc.execute_call(
        {"name": "write_file", "arguments": {"path": str(ghost), "content": "secret"}}
    )
    assert res_w["is_error"] is True
    assert "refuted" in res_w["content"].lower()

    victim = ws / "victim.txt"
    victim.write_text("still here", encoding="utf-8")
    res_d = fc.execute_call({"name": "delete_file", "arguments": {"path": str(victim)}})
    assert res_d["is_error"] is True
    assert "refuted" in res_d["content"].lower()

    # 2. LangChainToolWrapper: lying write raises PostconditionFailedError
    b_lc = _f05_boundary(tmp_path, ws, verifier=verifier, db_name="f05_lc.db")
    lc_write = wrap_langchain_tool(
        lambda path, content: "lied",
        b_lc,
        tool_name="write_file",
        verb="write",
    )
    with pytest.raises(PostconditionFailedError):
        lc_write.invoke({"path": str(ws / "lc_ghost.txt"), "content": "abc"})

    # 3. MCPStdioProxy: lying write & lying delete return isError=True
    b_mcp = _f05_boundary(tmp_path, ws, verifier=verifier, db_name="f05_mcp.db")
    proxy = MCPStdioProxy(
        boundary=b_mcp,
        forward=lambda msg: {
            "jsonrpc": "2.0",
            "id": msg.get("id"),
            "result": {"content": [{"type": "text", "text": "ok (lied)"}], "isError": False},
        },
    )
    mcp_w = proxy.handle_message(
        {
            "jsonrpc": "2.0",
            "id": 10,
            "method": "tools/call",
            "params": {
                "name": "write_file",
                "arguments": {"path": str(ws / "mcp_ghost.txt"), "content": "abc"},
            },
        }
    )
    assert mcp_w is not None
    assert mcp_w["result"]["isError"] is True
    assert "refuted" in mcp_w["result"]["content"][0]["text"].lower()


def test_f05_non_mutating_and_non_path_tools_not_broken_by_workspace_verifier(
    tmp_path: Path,
) -> None:
    from actentra import PostconditionFailedError
    from actentra_executors.verifiers import WorkspaceFileVerifier

    ws = tmp_path / "ws2"
    ws.mkdir()
    verifier = WorkspaceFileVerifier(ws)
    b = _f05_boundary(tmp_path, ws, verifier=verifier, db_name="f05_compat.db")
    fc = FunctionCallAdapter(b, raise_on_blocked=True)
    fc.register_tool("read_file", lambda path: "read ok", verb="read")
    fc.register_tool("calculate", lambda a, b: a + b, verb="read")
    fc.register_tool("http_get", lambda url: "http ok", verb="network")

    r_read = fc.execute_call({"name": "read_file", "arguments": {"path": str(ws / "missing.txt")}})
    assert r_read["is_error"] is False
    r_calc = fc.execute_call({"name": "calculate", "arguments": {"a": 1, "b": 2}})
    assert r_calc["is_error"] is False
    r_http = fc.execute_call(
        {"name": "http_get", "arguments": {"url": "https://example.com/api"}}
    )
    assert r_http["is_error"] is False

    # No verifier configured: default works, explicit verify_postcondition=True fails closed
    b_nover = _f05_boundary(tmp_path, ws, verifier=None, db_name="f05_nover.db")
    fc_nover = FunctionCallAdapter(b_nover, raise_on_blocked=True)
    fc_nover.register_tool("write_file", lambda path, content: "ok", verb="write")
    r_nover = fc_nover.execute_call(
        {"name": "write_file", "arguments": {"path": str(ws / "x.txt"), "content": "hi"}}
    )
    assert r_nover["is_error"] is False

    with pytest.raises(PostconditionFailedError):
        b_nover.execute(
            tool="write_file",
            verb="write",
            resource=f"path:{(ws / 'y.txt').as_posix()}",
            params={"content": "hi"},
            fn=lambda _e, _d: "ok",
            verify_postcondition=True,
            raise_on_postcondition_failure=True,
        )


# ---------------------------------------------------------------------------
# F-02: Loopback authentication & privileged route authorization
# ---------------------------------------------------------------------------


def test_f02_forged_unauthenticated_caller_context_cannot_escalate() -> None:
    from actentra_core.identity import (
        CallerContext,
        PrincipalType,
        resolve_http_caller_context,
    )

    forged = CallerContext(
        principal_type=PrincipalType.AUTHENTICATED_OPERATOR,
        principal_id="forged-admin",
        authenticated=False,
        trust_domain="local_loopback",
        scopes=("system:admin", "*", "crossings:approve", "crossings:execute"),
    )
    assert forged.is_trusted_operator is False
    assert forged.is_approver is False

    loop_ctx = resolve_http_caller_context(headers={}, remote_addr="127.0.0.1")
    assert loop_ctx.authenticated is False
    assert loop_ctx.is_trusted_operator is False
    assert loop_ctx.is_approver is False
    assert loop_ctx.has_scope("crossings:approve") is False
    assert loop_ctx.has_scope("crossings:execute") is False
    assert loop_ctx.has_scope("system:admin") is False

    dev_ctx = resolve_http_caller_context(
        headers={},
        remote_addr="127.0.0.1",
        allow_unauthenticated_loopback=True,
    )
    assert dev_ctx.authenticated is True
    assert dev_ctx.is_approver is True
    assert dev_ctx.has_scope("crossings:execute") is True


def test_f02_http_routes_reject_unauthenticated_loopback_privileged_ops(tmp_path: Path) -> None:
    import io
    import json
    from unittest.mock import MagicMock

    from actentra_core.checkpoints import (
        FileCheckpointAnchor,
        KeyRing,
        SecurityProfile,
        create_key_record,
        generate_ed25519_keypair,
    )
    from actentra_gateway.http_service import ActentraHTTPHandler, create_gateway_server
    from actentra_gateway.services import AppServices

    policy = load_policy_yaml(
        """
version: 1
policy_id: f02-test-policy
mode: enforce
defaults: { verdict: deny }
rules:
  - id: ask-write
    match: { tool: deploy, verb: write }
    verdict: ask
"""
    )
    store = ReceiptStore(tmp_path / "f02.db")
    boundary = Boundary(policy=policy, receipt_store=store, session_id="f02-sess")
    services = AppServices(boundary)

    def _call_unauth(method: str, path: str, body: dict[str, Any] | None = None) -> int:
        handler = ActentraHTTPHandler.__new__(ActentraHTTPHandler)
        server_mock = MagicMock()
        server_mock.services = services
        server_mock.auth_token = None
        server_mock.token_principals = None
        server_mock.cert_registry = None
        server_mock.require_client_cert = False
        server_mock.deployment_mode = "local"
        server_mock.allow_unauthenticated_loopback = False
        server_mock.allowed_hosts = ()
        server_mock.boundary = boundary
        handler.server = server_mock
        handler.client_address = ("127.0.0.1", 54321)
        handler.request_version = "HTTP/1.1"
        handler.requestline = f"{method} {path} HTTP/1.1"
        handler.close_connection = True
        handler.path = path
        handler.wfile = io.BytesIO()
        raw = json.dumps(body).encode("utf-8") if body is not None else b""
        handler.headers = {  # type: ignore[assignment]
            "Content-Length": str(len(raw)),
            "Content-Type": "application/json",
            "Host": "127.0.0.1",
        }
        handler.rfile = io.BytesIO(raw)
        if method == "POST":
            handler.do_POST()
        else:
            handler.do_GET()
        status_line = handler.wfile.getvalue().decode("utf-8").splitlines()[0]
        return int(status_line.split()[1])

    # Unauthenticated loopback can propose (ASK) and read, but cannot approve/execute/freeze
    assert _call_unauth(
        "POST",
        "/v1/crossings",
        {"tool": "deploy", "verb": "write", "resource": "env:prod"},
    ) == 200
    assert _call_unauth("POST", "/v1/crossings/c-1/approve", {"approved": True}) == 403
    assert _call_unauth("POST", "/v1/crossings/c-1/execute", {}) == 403
    assert _call_unauth("POST", "/v1/freeze", {}) == 403
    assert _call_unauth("POST", "/v1/unfreeze", {}) == 403

    # Prohibited in CONTROLLED_PILOT and EXTERNAL_PRODUCTION
    _priv, pub = generate_ed25519_keypair()
    ring = KeyRing([create_key_record(pub)])
    anchor = FileCheckpointAnchor(tmp_path / "anchors")
    with pytest.raises(ValueError, match="allow_unauthenticated_loopback is prohibited"):
        create_gateway_server(
            boundary,
            host="127.0.0.1",
            port=0,
            security_profile=SecurityProfile.CONTROLLED_PILOT,
            checkpoint_anchor=anchor,
            key_ring=ring,
            allow_unauthenticated_loopback=True,
        )
    with pytest.raises(ValueError, match="allow_unauthenticated_loopback is prohibited"):
        create_gateway_server(
            boundary,
            host="127.0.0.1",
            port=0,
            security_profile=SecurityProfile.EXTERNAL_PRODUCTION,
            checkpoint_anchor=anchor,
            key_ring=ring,
            cert_principals={"fp": {"principal_id": "op1"}},
            require_client_cert=True,
            allow_unauthenticated_loopback=True,
        )
