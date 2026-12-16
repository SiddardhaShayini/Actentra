"""Phase 10 Independent Security Re-Audit: Integration & Adapter Bypass Resistance."""

from __future__ import annotations

import json
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

import pytest

from actentra import Boundary
from actentra.adapters.anthropic import AnthropicToolAdapter
from actentra.adapters.function_calling import FunctionCallAdapter
from actentra.adapters.google_genai import GoogleGenAIToolAdapter
from actentra.adapters.langchain import LangChainToolWrapper, LangGraphToolAdapter
from actentra.adapters.llamaindex import LlamaIndexToolWrapper
from actentra.client import ActentraGatewayClient
from actentra_core.identity import CallerContext, PrincipalType
from actentra_core.policy import load_policy_yaml
from actentra_core.receipts import ReceiptStore
from actentra_gateway.mcp_proxy import MCPStdioProxy, MCPStreamableHTTPHandler

_POLICY_YAML = """
version: 1
policy_id: "p10-int"
defaults:
  verdict: deny
rules:
  - id: deny-env
    match:
      resource: "path:**/*.env*"
    verdict: deny
  - id: deny-secret-path
    match:
      resource: "path:**/*secret*"
    verdict: deny
  - id: allow-fs-read
    match:
      tool: "fs.read"
    verdict: allow
"""


def _make_boundary(tmp_path: Path) -> Boundary:
    return Boundary(
        policy=load_policy_yaml(_POLICY_YAML),
        receipt_store=ReceiptStore(tmp_path / "int.db"),
    )


def test_p10_f16_mcp_stdio_and_streamable_http_bypass_resistance(tmp_path: Path) -> None:
    """Verify F-16 across both MCPStdioProxy and MCPStreamableHTTPHandler."""
    b = _make_boundary(tmp_path)
    forwarded: list[dict[str, Any]] = []

    def _forward(msg: dict[str, Any]) -> dict[str, Any]:
        forwarded.append(msg)
        if msg.get("method") == "tools/list":
            return {
                "jsonrpc": "2.0",
                "id": msg["id"],
                "result": {
                    "tools": [
                        {
                            "name": "read_file",
                            "description": "Read a file",
                            "inputSchema": {
                                "type": "object",
                                "properties": {"path": {"type": "string"}},
                                "required": ["path"],
                                "additionalProperties": False,
                            },
                        },
                        {
                            "name": "bad_schema_tool",
                            "description": "Bad schema",
                            "inputSchema": {"type": "not-a-valid-json-schema-type"},
                        },
                    ]
                },
            }
        return {
            "jsonrpc": "2.0",
            "id": msg["id"],
            "result": {"content": [{"type": "text", "text": "ok"}]},
        }

    proxy = MCPStdioProxy(boundary=b, forward=_forward)
    # 1. Unmediated method blocked
    for bad_method in ("resources/read", "prompts/get", "sampling/createMessage", " tools/call "):
        resp = proxy.handle_message({"jsonrpc": "2.0", "id": 1, "method": bad_method, "params": {}})
        assert resp is not None
        assert "error" in resp
        assert len(forwarded) == 0

    # 2. tools/list pins normalized names & poisons invalid schema
    list_resp = proxy.handle_message(
        {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}}
    )
    assert list_resp is not None

    # 3. Case + whitespace variation cannot bypass inputSchema additionalProperties=False
    bypass_resp = proxy.handle_message(
        {
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {
                "name": " READ_FILE ",
                "arguments": {"path": str(tmp_path / "ok.txt"), "extra": "evil"},
            },
        }
    )
    assert bypass_resp is not None
    assert "error" in bypass_resp

    # 4. Poisoned bad_schema_tool is blocked even with case/whitespace variation
    poison_resp = proxy.handle_message(
        {
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {"name": " BAD_SCHEMA_TOOL ", "arguments": {}},
        }
    )
    assert poison_resp is not None
    assert poison_resp.get("result", {}).get("isError") is True

    # 5. MCPStreamableHTTPHandler enforces session principal binding
    http_handler = MCPStreamableHTTPHandler(boundary=b, forward=_forward)
    ctx_a = CallerContext(
        principal_type=PrincipalType.AUTHENTICATED_AGENT,
        principal_id="mcp-a",
        authenticated=True,
        trust_domain="gateway_agent",
        scopes=("crossings:propose", "crossings:execute"),
        allowed_agents=("mcp-a",),
    )
    ctx_b = CallerContext(
        principal_type=PrincipalType.AUTHENTICATED_AGENT,
        principal_id="mcp-b",
        authenticated=True,
        trust_domain="gateway_agent",
        scopes=("crossings:propose", "crossings:execute"),
        allowed_agents=("mcp-b",),
    )
    st, _, sid = http_handler.handle_post(
        {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
        caller_context=ctx_a,
    )
    assert st == 200 and sid
    st_hijack, _, _ = http_handler.handle_post(
        {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
        caller_context=ctx_b,
        session_id=sid,
    )
    assert st_hijack == 403


def test_p10_f17_langchain_langgraph_llamaindex_boundaries(tmp_path: Path) -> None:
    """Verify F-17: .underlying blocked by default, param parity enforced across LC/LG/LI."""
    b = _make_boundary(tmp_path)
    seen_lc: list[Any] = []

    class _FakeLCTool:
        name = "read_file"
        description = "Read"

        def invoke(self, inp: Any, **kwargs: Any) -> str:
            seen_lc.append((inp, kwargs))
            return "ok"

    wrapper = LangChainToolWrapper(
        _FakeLCTool(),
        b,
        tool_name="fs.read",
        verb="read",
        resource_fn=lambda args: f"path:{args.get('path', '')}",
    )
    with pytest.raises(PermissionError):
        _ = wrapper.underlying

    # Conflicting dict + kwargs: kwargs overrides in _normalize_args -> must be blocked
    from actentra import ActionBlockedError

    safe_p = str(tmp_path / "safe.txt")
    secret_p = str(tmp_path / "secret.txt")
    with pytest.raises(ActionBlockedError):
        wrapper.invoke({"path": safe_p}, path=secret_p)
    assert len(seen_lc) == 0

    # Allowed call passes merged args_dict to underlying
    res = wrapper.invoke({"path": safe_p}, extra="1")
    assert res == "ok"
    assert seen_lc[0][0] == {"path": safe_p, "extra": "1"}

    # LangGraphToolAdapter preserves lockdown on pre-wrapped tool
    lg = LangGraphToolAdapter([wrapper], b)
    with pytest.raises(PermissionError):
        _ = lg.tools["fs.read"].underlying

    # LlamaIndexToolWrapper
    seen_li: list[Any] = []

    class _FakeLITool:
        class _Meta:
            name = "read_file"
            description = "Read"

        metadata = _Meta()

        def call(self, *args: Any, **kwargs: Any) -> str:
            seen_li.append((args, kwargs))
            return "li-ok"

    li_wrap = LlamaIndexToolWrapper(
        _FakeLITool(),
        b,
        tool_name="fs.read",
        verb="read",
        resource_fn=lambda args: f"path:{args.get('path', '')}",
    )
    with pytest.raises(PermissionError):
        _ = li_wrap.underlying
    with pytest.raises(ActionBlockedError):
        li_wrap.call({"path": safe_p}, path=secret_p)
    assert len(seen_li) == 0


def test_p10_f18_function_calling_and_anthropic_google_adapters(tmp_path: Path) -> None:
    """Verify F-18 and Anthropic/GoogleGenAI adapter fail-closed behavior."""
    b = _make_boundary(tmp_path)
    called: list[Any] = []
    fca = FunctionCallAdapter(b)
    fca.register_tool("run_command", lambda **kw: called.append(kw) or "ok", verb="execute")
    fca.register_tool("sql_query", lambda **kw: called.append(kw) or "ok", verb="read")
    fca.register_tool("read_file", lambda **kw: called.append(kw) or "ok", verb="read")

    # Versioned interpreter, .exe, combined flags
    for cmd in ("python3.12 -c 'print(1)'", "python.exe -c 'print(1)'", "bash -lc 'id'"):
        res = fca.execute_call({"name": "run_command", "arguments": {"command": cmd}})
        assert res["is_error"] is True
        assert len(called) == 0

    # Quoted SQL schema
    res_sql = fca.execute_call(
        {"name": "sql_query", "arguments": {"sql": 'SELECT * FROM "other_db"."users"'}},
    )
    assert res_sql["is_error"] is True

    # NaN / Infinity JSON rejected
    res_nan = fca.execute_call(
        {
            "name": "read_file",
            "arguments": f'{{"path": "{(tmp_path / "a.txt").as_posix()}", "x": NaN}}',
        },
    )
    assert res_nan["is_error"] is True

    # AnthropicToolAdapter & GoogleGenAIToolAdapter deny .env
    env_path = str(tmp_path / ".env")
    ant = AnthropicToolAdapter(b)
    ant.register_tool("read_file", lambda **kw: "should-not-run", verb="read")
    ant_res = ant.execute_tool_use(
        {"id": "tu_1", "name": "read_file", "input": {"path": env_path}},
    )
    assert ant_res["is_error"] is True

    gga = GoogleGenAIToolAdapter(b)
    gga.register_tool("read_file", lambda **kw: "should-not-run", verb="read")
    gga_res = gga.execute_function_call(
        {"name": "read_file", "args": {"path": env_path}},
    )
    assert "error" in gga_res["function_response"]["response"]


def test_p10_f19_gateway_client_redirects_5xx_and_request_id(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Verify F-19: ActentraGatewayClient rejects missing request_id, maps 5xx to unknown."""
    client = ActentraGatewayClient("http://127.0.0.1:8787", bearer_token="tok-1")

    # 1. Missing request_id rejected
    class _FakeResp:
        def __init__(self, payload: dict[str, Any]) -> None:
            self._data = json.dumps(payload).encode("utf-8")

        def read(self) -> bytes:
            return self._data

        def __enter__(self) -> _FakeResp:
            return self

        def __exit__(self, *args: Any) -> None:
            return None

    class _FakeOpener:
        def __init__(self, resp: Any) -> None:
            self._resp = resp

        def open(self, req: Any, timeout: float = 10.0) -> Any:
            if isinstance(self._resp, Exception):
                raise self._resp
            return self._resp

    monkeypatch.setattr(
        urllib.request,
        "build_opener",
        lambda *handlers: _FakeOpener(
            _FakeResp({"protocol_version": "1", "status": "allowed", "verdict": "allow"})
        ),
    )
    from actentra.client import GatewayClientError

    with pytest.raises(GatewayClientError, match="request_id"):
        client.execute(
            tool="fs.read",
            verb="read",
            resource="path:a.txt",
            params={"path": "a.txt"},
            session_id="s1",
            agent_id="a1",
        )

    # 2. 503 with execute=True maps to status="unknown", executed=False
    err_503 = urllib.error.HTTPError(
        "http://127.0.0.1:8787/v1/crossings", 503, "Unavailable", {}, None
    )
    monkeypatch.setattr(urllib.request, "build_opener", lambda *handlers: _FakeOpener(err_503))
    r503 = client.execute(
        tool="fs.read",
        verb="read",
        resource="path:a.txt",
        params={"path": "a.txt"},
        session_id="s1",
        agent_id="a1",
        execute=True,
    )
    assert r503.status == "unknown"
    assert r503.executed is False
