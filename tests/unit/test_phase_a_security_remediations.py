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


# ---------------------------------------------------------------------------
# F-08 (Second Pass): Resource / Execution Target Integrity
# ---------------------------------------------------------------------------


def test_f08_conflicting_resource_and_target_rejected_across_all_adapters(
    tmp_path: Path,
) -> None:
    ws = tmp_path / "ws_conflict"
    ws.mkdir()
    safe_file = ws / "safe.txt"
    env_file = ws / ".env"

    policy = load_policy_yaml(
        f"""
version: 1
policy_id: f08-conflict-test
mode: enforce
defaults: {{ verdict: deny }}
rules:
  - id: deny-env
    match: {{ resource: "path:**/.env" }}
    verdict: deny
  - id: allow-safe-path
    match: {{ resource: "path:{safe_file.as_posix()}" }}
    verdict: allow
  - id: allow-safe-url
    match: {{ resource: "https://safe.example.com/**" }}
    verdict: allow
  - id: allow-safe-db
    match: {{ resource: "sqlite:///safe.db" }}
    verdict: allow
  - id: allow-safe-exec
    match: {{ resource: "exec:echo" }}
    verdict: allow
"""
    )

    # 1. FunctionCallAdapter: safe resource + protected filename
    b_fc = Boundary(policy=policy, receipt_store=ReceiptStore(tmp_path / "f08_c_fc.db"))
    fc = FunctionCallAdapter(b_fc, raise_on_blocked=False)
    fc_calls: list[dict[str, Any]] = []
    fc.register_tool("write_file", lambda **kw: fc_calls.append(kw) or "ran", verb="write")
    fc.register_tool("http_get", lambda **kw: fc_calls.append(kw) or "fetched", verb="network")
    fc.register_tool("sql_query", lambda **kw: fc_calls.append(kw) or "rows", verb="read")
    fc.register_tool("run_command", lambda **kw: fc_calls.append(kw) or "exec", verb="exec")

    r_fc = fc.execute_call(
        {
            "name": "write_file",
            "arguments": {
                "resource": f"path:{safe_file.as_posix()}",
                "filename": str(env_file),
                "content": "SECRET=1",
            },
        }
    )
    assert r_fc["is_error"] is True
    assert "Conflicting resource metadata" in r_fc["content"]
    assert fc_calls == []

    # Conflicting path + filename, URL, SQL, and exec arguments
    r_path2 = fc.execute_call(
        {
            "name": "write_file",
            "arguments": {"path": str(safe_file), "filename": str(env_file), "content": "x"},
        }
    )
    assert r_path2["is_error"] is True
    assert "Conflicting target resource arguments" in r_path2["content"]

    r_url = fc.execute_call(
        {
            "name": "http_get",
            "arguments": {
                "resource": "https://safe.example.com/ok",
                "url": "http://169.254.169.254/latest/meta-data",
            },
        }
    )
    assert r_url["is_error"] is True
    assert "Conflicting resource metadata" in r_url["content"]

    r_sql = fc.execute_call(
        {
            "name": "sql_query",
            "arguments": {
                "resource": "sqlite:///safe.db",
                "database": "sqlite:///secret.db",
                "query": "SELECT 1",
            },
        }
    )
    assert r_sql["is_error"] is True
    assert "Conflicting resource metadata" in r_sql["content"]

    r_cmd = fc.execute_call(
        {
            "name": "run_command",
            "arguments": {"resource": "exec:echo", "command": "rm -rf /"},
        }
    )
    assert r_cmd["is_error"] is True
    assert "Conflicting resource metadata" in r_cmd["content"]
    assert fc_calls == []

    # 2. Legitimate resource-only call (explicit resource param) & matching resource+path
    def _write_by_res(resource: str, content: str) -> str:
        fc_calls.append({"resource": resource, "content": content})
        return "ran"

    fc.register_tool("write_by_resource", _write_by_res, verb="write")
    r_legit = fc.execute_call(
        {
            "name": "write_by_resource",
            "arguments": {"resource": f"path:{safe_file.as_posix()}", "content": "ok"},
        }
    )
    assert r_legit["is_error"] is False
    r_agree = fc.execute_call(
        {
            "name": "write_file",
            "arguments": {
                "resource": f"path:{safe_file.as_posix()}",
                "path": str(safe_file),
                "content": "ok",
            },
        }
    )
    assert r_agree["is_error"] is False
    assert len(fc_calls) == 2

    # 3. LangChainToolWrapper: safe resource + protected filename rejected before call
    lc_calls: list[dict[str, Any]] = []
    wrapped = wrap_langchain_tool(
        lambda **kw: lc_calls.append(kw) or "ran",
        b_fc,
        tool_name="write_file",
        verb="write",
    )
    with pytest.raises(ValueError, match="Conflicting resource metadata"):
        wrapped.invoke(
            {
                "resource": f"path:{safe_file.as_posix()}",
                "filename": str(env_file),
                "content": "SECRET=1",
            }
        )
    assert lc_calls == []

    # 4. MCPStdioProxy: safe resource + protected filename rejected before forwarding
    b_mcp = Boundary(policy=policy, receipt_store=ReceiptStore(tmp_path / "f08_c_mcp.db"))
    fwd: list[dict[str, Any]] = []
    proxy = MCPStdioProxy(
        boundary=b_mcp,
        forward=lambda m: fwd.append(m) or {"jsonrpc": "2.0", "id": m.get("id"), "result": {}},
    )
    r_mcp = proxy.handle_message(
        {
            "jsonrpc": "2.0",
            "id": 99,
            "method": "tools/call",
            "params": {
                "name": "write_file",
                "arguments": {
                    "resource": f"path:{safe_file.as_posix()}",
                    "filename": str(env_file),
                    "content": "SECRET=1",
                },
            },
        }
    )
    assert r_mcp is not None
    assert r_mcp["result"]["isError"] is True
    assert "Conflicting resource metadata" in r_mcp["result"]["content"][0]["text"]
    assert fwd == []


# ---------------------------------------------------------------------------
# F-08 Complete Operation Integrity: Findings 1, 2, 3, and 4
# ---------------------------------------------------------------------------


def test_f08_finding1_unknown_target_and_output_file_rejected(tmp_path: Path) -> None:
    ws = tmp_path / "ws_f1"
    ws.mkdir()
    safe_file = ws / "safe.txt"
    env_file = ws / ".env"

    policy = load_policy_yaml(
        f"""
version: 1
policy_id: f08-finding1
mode: enforce
defaults: {{ verdict: deny }}
rules:
  - id: allow-safe
    match: {{ resource: "path:{safe_file.as_posix()}" }}
    verdict: allow
  - id: allow-calc
    match: {{ tool: calculate, verb: read, resource: "tool:calculate" }}
    verdict: allow
"""
    )
    b = Boundary(policy=policy, receipt_store=ReceiptStore(tmp_path / "f1.db"))
    fc = FunctionCallAdapter(b, raise_on_blocked=False)
    calls: list[dict[str, Any]] = []

    def export_report(output_file: str, data: str) -> str:
        calls.append({"output_file": output_file, "data": data})
        return "exported"

    def copy_to(target: str, data: str) -> str:
        calls.append({"target": target, "data": data})
        return "copied"

    def save_to(out_path: str, data: str) -> str:
        calls.append({"out_path": out_path, "data": data})
        return "saved"

    fc.register_tool("export_report", export_report, verb="write")
    fc.register_tool("copy_to", copy_to, verb="write")
    fc.register_tool("save_to", save_to, verb="write")
    fc.register_tool("write_varkw", lambda **kw: calls.append(kw) or "ran", verb="write")
    fc.register_tool("calculate", lambda a, b: a + b, verb="read")

    # 1. FunctionCallAdapter: explicit resource must NOT substitute for unknown target args
    for tool_name, target_key in (
        ("export_report", "output_file"),
        ("copy_to", "target"),
        ("save_to", "out_path"),
        ("write_varkw", "output_file"),
    ):
        resp = fc.execute_call(
            {
                "name": tool_name,
                "arguments": {
                    "resource": f"path:{safe_file.as_posix()}",
                    target_key: str(env_file),
                    "data": "SECRET",
                },
            }
        )
        assert resp["is_error"] is True, f"{tool_name} should fail closed"
        assert "Explicit 'resource' metadata cannot substitute" in resp["content"]
    assert calls == []

    # 2. LangChainToolWrapper: export_report(output_file, data) rejects resource substitution
    lc_export = wrap_langchain_tool(export_report, b, tool_name="export_report", verb="write")
    with pytest.raises(ValueError, match="Explicit 'resource' metadata cannot substitute"):
        lc_export.invoke(
            {
                "resource": f"path:{safe_file.as_posix()}",
                "output_file": str(env_file),
                "data": "SECRET",
            }
        )
    assert calls == []

    # 3. MCPStdioProxy: rejects resource substitution for output_file/target
    fwd: list[dict[str, Any]] = []
    proxy = MCPStdioProxy(
        boundary=b,
        forward=lambda m: fwd.append(m) or {"jsonrpc": "2.0", "id": m.get("id"), "result": {}},
    )
    mcp_resp = proxy.handle_message(
        {
            "jsonrpc": "2.0",
            "id": 101,
            "method": "tools/call",
            "params": {
                "name": "write_file",
                "arguments": {
                    "resource": f"path:{safe_file.as_posix()}",
                    "output_file": str(env_file),
                    "data": "SECRET",
                },
            },
        }
    )
    assert mcp_resp is not None
    assert mcp_resp["result"]["isError"] is True
    mcp_text = mcp_resp["result"]["content"][0]["text"]
    assert "Explicit 'resource' metadata cannot substitute" in mcp_text
    assert fwd == []

    # 4. Resource-independent read tool still works
    calc_resp = fc.execute_call({"name": "calculate", "arguments": {"a": 10, "b": 5}})
    assert calc_resp["is_error"] is False
    assert calc_resp["content"] == "15"


@pytest.mark.parametrize(
    "bad_cmd",
    [
        "echo ok; rm -rf /",
        "echo ok && cat /app/.env",
        "echo ok || id",
        "echo ok | sh",
        "echo secret > /app/.env",
        "echo ok < /app/.env",
        "echo $(cat /app/.env)",
        "echo `id`",
        "echo ${HOME}",
        "echo ok\nrm -rf /",
        "echo ok & calc",
        "python -c 'import os'",
        "bash -c 'id'",
        "cmd /c dir",
        "powershell -Command whoami",
    ],
)
def test_f08_finding2_shell_injection_and_compound_commands_rejected(
    tmp_path: Path, bad_cmd: str
) -> None:
    policy = load_policy_yaml(
        """
version: 1
policy_id: f08-finding2
mode: enforce
defaults: { verdict: deny }
rules:
  - id: allow-echo
    match: { resource: "exec:echo" }
    verdict: allow
  - id: allow-python
    match: { resource: "exec:python" }
    verdict: allow
  - id: allow-bash
    match: { resource: "exec:bash" }
    verdict: allow
  - id: allow-cmd
    match: { resource: "exec:cmd" }
    verdict: allow
  - id: allow-pwsh
    match: { resource: "exec:powershell" }
    verdict: allow
"""
    )
    b = Boundary(policy=policy, receipt_store=ReceiptStore(tmp_path / "f2.db"))
    fc = FunctionCallAdapter(b, raise_on_blocked=False)
    calls: list[Any] = []
    fc.register_tool("run_command", lambda **kw: calls.append(kw) or "ran", verb="exec")

    resp = fc.execute_call({"name": "run_command", "arguments": {"command": bad_cmd}})
    assert resp["is_error"] is True, f"Compound/unsafe shell command must fail: {bad_cmd!r}"
    assert calls == []

    # LangChain
    wrapped = wrap_langchain_tool(
        lambda **kw: calls.append(kw) or "ran", b, tool_name="run_command", verb="exec"
    )
    with pytest.raises(ValueError):
        wrapped.invoke({"command": bad_cmd})
    assert calls == []

    # MCP
    fwd: list[dict[str, Any]] = []
    proxy = MCPStdioProxy(
        boundary=b,
        forward=lambda m: fwd.append(m) or {"jsonrpc": "2.0", "id": m.get("id"), "result": {}},
    )
    mcp_resp = proxy.handle_message(
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {"name": "run_command", "arguments": {"command": bad_cmd}},
        }
    )
    assert mcp_resp is not None
    assert mcp_resp["result"]["isError"] is True
    assert fwd == []


def test_f08_finding2_structured_and_safe_single_exec_allowed(tmp_path: Path) -> None:
    policy = load_policy_yaml(
        """
version: 1
policy_id: f08-finding2-ok
mode: enforce
defaults: { verdict: deny }
rules:
  - id: allow-echo
    match: { resource: "exec:echo" }
    verdict: allow
"""
    )
    b = Boundary(policy=policy, receipt_store=ReceiptStore(tmp_path / "f2_ok.db"))
    fc = FunctionCallAdapter(b, raise_on_blocked=True)
    fc.register_tool("run_command", lambda **kw: "ok", verb="exec")

    r1 = fc.execute_call({"name": "run_command", "arguments": {"command": "echo 'hello world'"}})
    assert r1["is_error"] is False
    r2 = fc.execute_call(
        {
            "name": "run_command",
            "arguments": {"executable": "echo", "argv": ["echo", "hello world"]},
        }
    )
    assert r2["is_error"] is False

    # Conflicting executable and argv[0] rejected
    with pytest.raises(ValueError, match="Conflicting executable"):
        fc.execute_call(
            {
                "name": "run_command",
                "arguments": {"executable": "echo", "argv": ["rm", "-rf", "/"]},
            }
        )


def test_f08_finding3_sql_operation_integrity(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import sqlite3

    from actentra_executors.fs import ExecutorError
    from actentra_executors.sqlite import ScopedSQLiteExecutor

    main_db = tmp_path / "main.db"
    sec_db = tmp_path / "secret.db"
    c1 = sqlite3.connect(main_db)
    c1.execute("CREATE TABLE items (id INT, name TEXT)")
    c1.execute("INSERT INTO items VALUES (1, 'ok')")
    c1.commit()
    c1.close()

    c2 = sqlite3.connect(sec_db)
    c2.execute("CREATE TABLE keys (val TEXT)")
    c2.execute("INSERT INTO keys VALUES ('TOP_SECRET')")
    c2.commit()
    c2.close()

    executor = ScopedSQLiteExecutor(main_db)
    sql_policy = load_policy_yaml(
        f"""
version: 1
policy_id: f08-finding3
mode: enforce
defaults: {{ verdict: deny }}
rules:
  - id: allow-sql
    match: {{ tool: sql.execute, verb: read, resource: "{executor.resource_id}*" }}
    verdict: allow
  - id: allow-adapter-sql
    match: {{ tool: sql_query, verb: read, resource: "sqlite:///default.db" }}
    verdict: allow
  - id: allow-mcp-sql
    match: {{ tool: sql.execute, verb: read, resource: "sqlite:///default.db" }}
    verdict: allow
"""
    )
    b = Boundary(policy=sql_policy, receipt_store=ReceiptStore(tmp_path / "f3.db"))
    b.register_executor("sql.execute", executor.execute)

    # 1. ScopedSQLiteExecutor blocks ATTACH, DETACH, multi-statement
    for bad_sql in (
        f"ATTACH DATABASE '{sec_db.as_posix()}' AS aux",
        "DETACH DATABASE aux",
        f"SELECT * FROM items; ATTACH DATABASE '{sec_db.as_posix()}' AS aux",  # noqa: S608
    ):
        with pytest.raises(ExecutorError):
            b.run(
                tool="sql.execute",
                verb="read",
                resource=executor.resource_id,
                params={"query": bad_sql},
            )

    # 2. Pre-attached database on connection is blocked by _authorizer db_name check
    real_connect = sqlite3.connect

    def _connect_with_preattached(*args: Any, **kwargs: Any) -> sqlite3.Connection:
        conn = real_connect(*args, **kwargs)
        conn.execute(f"ATTACH DATABASE '{sec_db.as_posix()}' AS aux")
        return conn

    monkeypatch.setattr(sqlite3, "connect", _connect_with_preattached)
    with pytest.raises(ExecutorError, match="Unauthorized table or SQL operation"):
        b.run(
            tool="sql.execute",
            verb="read",
            resource=executor.resource_id,
            params={"query": "SELECT val FROM aux.keys"},
        )
    monkeypatch.undo()

    # Legitimate main-DB query succeeds
    ok_res = b.run(
        tool="sql.execute",
        verb="read",
        resource=executor.resource_id,
        params={"query": "SELECT u.id FROM items u"},
    )
    assert ok_res.status == "success"
    assert ok_res.result["rows"] == [[1]]

    # 3. Adapter & MCP reject ATTACH, DETACH, multi-statement, and non-main schema access
    fc = FunctionCallAdapter(b, raise_on_blocked=False)
    calls: list[Any] = []
    fc.register_tool("sql_query", lambda **kw: calls.append(kw) or "rows", verb="read")

    for bad_sql in (
        f"ATTACH DATABASE '{sec_db.as_posix()}' AS aux",
        "DETACH DATABASE aux",
        "SELECT * FROM items; DROP TABLE items",
        "SELECT val FROM aux.keys",
    ):
        r = fc.execute_call({"name": "sql_query", "arguments": {"query": bad_sql}})
        assert r["is_error"] is True, f"SQL adapter should reject {bad_sql!r}"

    fwd: list[dict[str, Any]] = []
    proxy = MCPStdioProxy(
        boundary=b,
        forward=lambda m: fwd.append(m) or {"jsonrpc": "2.0", "id": m.get("id"), "result": {}},
    )
    for bad_sql in (
        f"ATTACH DATABASE '{sec_db.as_posix()}' AS aux",
        "SELECT * FROM items; SELECT * FROM aux.keys",
        "SELECT val FROM aux.keys",
    ):
        mr = proxy.handle_message(
            {
                "jsonrpc": "2.0",
                "id": 7,
                "method": "tools/call",
                "params": {"name": "sql_query", "arguments": {"query": bad_sql}},
            }
        )
        assert mr is not None
        assert mr["result"]["isError"] is True

    # CTE DELETE classified as delete (denied by allow-mcp-sql which only allows verb=read)
    cte_del = proxy.handle_message(
        {
            "jsonrpc": "2.0",
            "id": 8,
            "method": "tools/call",
            "params": {
                "name": "sql_query",
                "arguments": {"query": "WITH c AS (SELECT 1) DELETE FROM items"},
            },
        }
    )
    assert cte_del is not None
    assert cte_del["result"]["isError"] is True
    assert calls == []
    assert fwd == []

    # Legitimate adapter query with table.column alias works
    r_ok = fc.execute_call(
        {"name": "sql_query", "arguments": {"query": "SELECT u.id FROM main.items u"}}
    )
    assert r_ok["is_error"] is False


def test_f08_finding4_filesystem_identity_resolves_symlinks_and_unc(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import os

    from actentra_core.canonicalize import CanonicalizationError, canonicalize_windows_path

    ws = tmp_path / "ws_f4"
    ws.mkdir()
    outside = tmp_path / "outside_f4"
    outside.mkdir()
    secret_env = outside / ".env"
    secret_env.write_text("SECRET=1", encoding="utf-8")
    alias_path = ws / "link_dir" / ".env"

    # 1. UNC symlink target rejected by canonicalize_windows_path(..., resolve_fs=True)
    if os.name == "nt":
        monkeypatch.setattr(
            os.path,
            "realpath",
            lambda _p: r"\\?\UNC\evil-server\share\secret.txt",
        )
        with pytest.raises(CanonicalizationError, match="UNC"):
            canonicalize_windows_path(str(ws / "x.txt"), resolve_fs=True)
        monkeypatch.undo()

    # 2. Symlink/junction resolution at adapter resolver layer blocks escape BEFORE invocation
    real_realpath = os.path.realpath

    def _mock_realpath(p: Any) -> str:
        s = str(p)
        if "link_dir" in s:
            return str(secret_env)
        return real_realpath(s)

    monkeypatch.setattr(os.path, "realpath", _mock_realpath)

    policy = load_policy_yaml(
        f"""
version: 1
policy_id: f08-finding4
mode: enforce
defaults: {{ verdict: deny }}
rules:
  - id: deny-env
    match: {{ resource: "path:**/.env" }}
    verdict: deny
  - id: allow-ws
    match: {{ tool: read_file, verb: read, resource: "path:{ws.as_posix()}/**" }}
    verdict: allow
"""
    )
    b = Boundary(policy=policy, receipt_store=ReceiptStore(tmp_path / "f4.db"))
    fc = FunctionCallAdapter(b, raise_on_blocked=False)
    calls: list[Any] = []
    fc.register_tool("read_file", lambda path: calls.append(path) or "read", verb="read")

    resp = fc.execute_call({"name": "read_file", "arguments": {"path": str(alias_path)}})
    assert resp["is_error"] is True
    assert "deny-env" in resp["content"] or "Blocked" in resp["content"]
    assert calls == []
