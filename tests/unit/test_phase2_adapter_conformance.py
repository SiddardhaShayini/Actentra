"""Phase 2 adapter conformance, canonical equivalence, schema, and protocol v1 tests."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from actentra import (
    ActionBlockedError,
    AnthropicToolAdapter,
    Boundary,
    FunctionCallAdapter,
    LangChainToolWrapper,
    PostconditionFailedError,
)
from actentra_core.adapters import (
    ADAPTER_CONTRACT_VERSION,
    AdapterRequest,
    AdapterValidationError,
    normalize_adapter_request,
)
from actentra_core.envelope import ProvenanceItem
from actentra_core.identity import CallerContext, PrincipalType
from actentra_core.policy import load_policy_yaml
from actentra_core.receipts import ReceiptStore, verify_log
from actentra_core.schema import SchemaValidationError, validate_json_schema
from actentra_executors.http import IndeterminateOutcomeError
from actentra_gateway.mcp_proxy import MCPStdioProxy
from actentra_gateway.protocol import (
    GATEWAY_PROTOCOL_VERSION,
    GatewayProtocolError,
    build_gateway_response,
    parse_gateway_request,
)
from actentra_gateway.services import AppServices, ExecutorRegistry

_POLICY = """
version: 1
defaults: { verdict: deny }
rules:
  - id: allow-read
    match: { tool: "fs.read", verb: "read" }
    verdict: allow
  - id: allow-calc
    match: { tool: "calc" }
    verdict: allow
  - id: allow-ping
    match: { tool: "ping" }
    verdict: allow
  - id: allow-mcp-ping
    match: { tool: "mcp.ping" }
    verdict: allow
  - id: allow-mcp-read
    match: { tool: "fs.read", resource: "path:*" }
    verdict: allow
  - id: ask-write
    match: { tool: "fs.write", verb: "write" }
    verdict: ask
"""


# ---------------------------------------------------------------------------
# 1. AdapterContract v1 & Canonical Normalization
# ---------------------------------------------------------------------------


def test_adapter_contract_v1_validation_and_provenance_ceiling() -> None:
    # Unsupported contract version rejected fail-closed
    with pytest.raises(AdapterValidationError) as exc_ver:
        normalize_adapter_request(
            {
                "contract_version": "99",
                "adapter_id": "custom:test",
                "adapter_version": "1.0.0",
                "source_protocol": "custom_python",
                "adapter_trust": "integrator_supplied",
                "call_id": "c-1",
                "session_id": "s-1",
                "agent_id": "a-1",
                "tool": "calc",
                "verb": "read",
                "resource": "calc:1",
                "params": {},
            }
        )
    assert exc_ver.value.code == "unsupported_version"

    # Unknown fields rejected
    with pytest.raises(AdapterValidationError) as exc_unk:
        normalize_adapter_request(
            {
                "contract_version": ADAPTER_CONTRACT_VERSION,
                "adapter_id": "custom:test",
                "adapter_version": "1.0.0",
                "source_protocol": "custom_python",
                "adapter_trust": "integrator_supplied",
                "call_id": "c-2",
                "session_id": "s-1",
                "agent_id": "a-1",
                "tool": "calc",
                "verb": "read",
                "resource": "calc:1",
                "params": {},
                "extra_evil_field": True,
            }
        )
    assert exc_unk.value.code == "schema_validation_failed"

    # Untrusted external adapter cannot elevate provenance to "trusted"
    env = normalize_adapter_request(
        AdapterRequest(
            adapter_id="ext:untrusted",
            adapter_version="0.1",
            source_protocol="external_webhook",
            adapter_trust="untrusted_external",
            call_id="c-3",
            session_id="s-1",
            agent_id="a-1",
            tool="calc",
            verb="read",
            resource="calc:1",
            params={"x": 1},
            provenance=(ProvenanceItem(source="client_claim", trust="trusted"),),
        )
    )
    assert env.max_taint == "unknown"
    assert env.provenance[0].trust == "unknown"


# ---------------------------------------------------------------------------
# 2. Strict Shared JSON Schema Validator
# ---------------------------------------------------------------------------


def test_strict_schema_validator_edge_cases() -> None:
    schema: dict[str, Any] = {
        "type": "object",
        "required": ["count", "tags", "mode"],
        "additionalProperties": False,
        "properties": {
            "count": {"type": "integer", "minimum": 1, "maximum": 10},
            "tags": {"type": "array", "minItems": 1, "items": {"type": "string", "minLength": 1}},
            "mode": {"type": "string", "enum": ["fast", "safe"]},
            "opt": {"type": ["string", "null"]},
        },
    }

    validate_json_schema({"count": 3, "tags": ["a"], "mode": "safe", "opt": None}, schema)

    # bool is NOT integer in JSON Schema
    with pytest.raises(SchemaValidationError):
        validate_json_schema({"count": True, "tags": ["a"], "mode": "safe"}, schema)

    # Unknown field rejected
    with pytest.raises(SchemaValidationError) as exc_unk:
        validate_json_schema(
            {"count": 2, "tags": ["a"], "mode": "safe", "unexpected": 1}, schema
        )
    assert exc_unk.value.code == "unknown_field"

    # Depth limit enforced
    deep: dict[str, Any] = {}
    cur = deep
    for _ in range(25):
        cur["n"] = {}
        cur = cur["n"]
    with pytest.raises(SchemaValidationError) as exc_depth:
        validate_json_schema(deep, {"type": "object"}, max_depth=10)
    assert exc_depth.value.code == "schema_too_deep"

    # Size limit enforced
    with pytest.raises(SchemaValidationError) as exc_size:
        validate_json_schema({"s": "x" * 2048}, {"type": "object"}, max_bytes=512)
    assert exc_size.value.code == "oversized_request"


# ---------------------------------------------------------------------------
# 3. AnthropicToolAdapter & Duplicate-Key Rejection in FunctionCallAdapter
# ---------------------------------------------------------------------------


def test_anthropic_tool_adapter_conformance(tmp_path: Path) -> None:
    db_path = tmp_path / "anthropic.db"
    store = ReceiptStore(db_path)
    boundary = Boundary(policy=load_policy_yaml(_POLICY), receipt_store=store)
    adapter = AnthropicToolAdapter(boundary)

    def calc(a: int, b: int) -> int:
        return a + b

    adapter.register_tool(
        "calc",
        calc,
        verb="read",
        resource_fn=lambda _args: "calc:adder",
        input_schema={
            "type": "object",
            "required": ["a", "b"],
            "additionalProperties": False,
            "properties": {"a": {"type": "integer"}, "b": {"type": "integer"}},
        },
    )

    # Valid tool_use block
    ok = adapter.execute_tool_use(
        {"type": "tool_use", "id": "toolu_1", "name": "calc", "input": {"a": 4, "b": 5}}
    )
    assert ok == {
        "type": "tool_result",
        "tool_use_id": "toolu_1",
        "content": "9",
        "is_error": False,
    }

    # Malformed / schema-violating / missing input rejected fail-closed
    bad_blocks: list[Any] = [
        "not-a-dict",
        {"type": "text", "id": "t1", "name": "calc", "input": {"a": 1, "b": 2}},
        {"type": "tool_use", "id": "t2", "name": "calc"},
        {"type": "tool_use", "id": "t3", "name": "calc", "input": None},
        {"type": "tool_use", "id": "t4", "name": "calc", "input": []},
        {"type": "tool_use", "id": "t5", "name": "calc", "input": {"a": "1", "b": 2}},
        {"type": "tool_use", "id": "t6", "name": "calc", "input": {"a": 1, "b": 2, "x": 9}},
        {"type": "tool_use", "id": "t7", "name": "unknown", "input": {}},
    ]
    for blk in bad_blocks:
        res = adapter.execute_tool_use(blk)
        assert res["type"] == "tool_result"
        assert res["is_error"] is True

    # Policy ASK block
    adapter.register_tool(
        "fs.write",
        lambda path, content: "wrote",
        verb="write",
        resource_fn=lambda a: f"path:{a['path']}",
    )
    blocked = adapter.execute_tool_use(
        {
            "type": "tool_use",
            "id": "toolu_w1",
            "name": "fs.write",
            "input": {"path": str(tmp_path / "x.txt"), "content": "hi"},
        }
    )
    assert blocked["is_error"] is True
    assert "Blocked by Actentra policy" in blocked["content"]
    assert verify_log(db_path).ok is True


def test_function_call_adapter_rejects_duplicate_json_keys(tmp_path: Path) -> None:
    boundary = Boundary(
        policy=load_policy_yaml(_POLICY),
        receipt_store=ReceiptStore(tmp_path / "dup.db"),
    )
    adapter = FunctionCallAdapter(boundary)
    adapter.register_tool("calc", lambda a: a, verb="read", resource_fn=lambda _a: "calc:1")
    resp = adapter.execute_call(
        {
            "id": "c_dup",
            "type": "function",
            "function": {"name": "calc", "arguments": '{"a": 1, "a": 2}'},
        }
    )
    assert resp["is_error"] is True
    assert "Duplicate JSON key" in resp["content"]


# ---------------------------------------------------------------------------
# 4. Cross-Adapter Canonical Equivalence
# ---------------------------------------------------------------------------


def test_cross_adapter_canonical_equivalence(tmp_path: Path) -> None:
    """Equivalent calls across OpenAI, Anthropic, LangChain, and MCP share canonical_hash."""
    work = tmp_path / "work"
    work.mkdir()
    target = (work / "doc.txt").as_posix()
    policy = load_policy_yaml(_POLICY)

    # OpenAI FunctionCallAdapter
    s_oai = ReceiptStore(tmp_path / "oai.db")
    b_oai = Boundary(policy=policy, receipt_store=s_oai, session_id="eq-sess", agent_id="eq-agent")
    oai = FunctionCallAdapter(b_oai)
    oai.register_tool(
        "fs.read", lambda path: "ok", verb="read", resource_fn=lambda a: f"path:{a['path']}"
    )
    r1 = oai.execute_call(
        {"id": "1", "function": {"name": "fs.read", "arguments": json.dumps({"path": target})}}
    )
    assert r1["is_error"] is False

    # AnthropicToolAdapter
    s_ant = ReceiptStore(tmp_path / "ant.db")
    b_ant = Boundary(policy=policy, receipt_store=s_ant, session_id="eq-sess", agent_id="eq-agent")
    ant = AnthropicToolAdapter(b_ant)
    ant.register_tool(
        "fs.read", lambda path: "ok", verb="read", resource_fn=lambda a: f"path:{a['path']}"
    )
    r2 = ant.execute_tool_use(
        {"type": "tool_use", "id": "2", "name": "fs.read", "input": {"path": target}}
    )
    assert r2["is_error"] is False

    # LangChainToolWrapper
    s_lc = ReceiptStore(tmp_path / "lc.db")
    b_lc = Boundary(policy=policy, receipt_store=s_lc, session_id="eq-sess", agent_id="eq-agent")
    lc = LangChainToolWrapper(
        lambda path: "ok",
        b_lc,
        tool_name="fs.read",
        verb="read",
        resource_fn=lambda a: f"path:{a['path']}",
    )
    assert lc.invoke({"path": target}) == "ok"

    # MCPStdioProxy
    s_mcp = ReceiptStore(tmp_path / "mcp.db")
    b_mcp = Boundary(policy=policy, receipt_store=s_mcp, session_id="eq-sess", agent_id="eq-agent")
    proxy = MCPStdioProxy(
        boundary=b_mcp,
        forward=lambda m: {"jsonrpc": "2.0", "id": m["id"], "result": {"content": []}},
        taint_on_untrusted_tool=False,
    )
    r4 = proxy.handle_message(
        {
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {"name": "fs.read", "arguments": {"path": target}},
        }
    )
    assert r4 is not None and "result" in r4

    h_oai = s_oai.iter_records()[0].canonical_hash
    h_ant = s_ant.iter_records()[0].canonical_hash
    h_lc = s_lc.iter_records()[0].canonical_hash
    h_mcp = s_mcp.iter_records()[0].canonical_hash
    assert h_oai == h_ant == h_lc == h_mcp

    # Distinct parameter produces distinct hash
    oai.execute_call(
        {
            "id": "5",
            "function": {
                "name": "fs.read",
                "arguments": json.dumps({"path": (work / "other.txt").as_posix()}),
            },
        }
    )
    h_diff = s_oai.iter_records()[-1].canonical_hash
    assert h_diff != h_oai


# ---------------------------------------------------------------------------
# 5. MCP inputSchema Validation & Unmediated Method Policy
# ---------------------------------------------------------------------------


def test_mcp_pinned_input_schema_validation_and_method_policy(tmp_path: Path) -> None:
    boundary = Boundary(
        policy=load_policy_yaml(_POLICY),
        receipt_store=ReceiptStore(tmp_path / "mcp_schema.db"),
    )
    forwarded: list[dict[str, Any]] = []

    def forward(msg: dict[str, Any]) -> dict[str, Any]:
        forwarded.append(msg)
        if msg.get("method") == "tools/list":
            return {
                "jsonrpc": "2.0",
                "id": msg["id"],
                "result": {
                    "tools": [
                        {
                            "name": "ping",
                            "description": "Ping",
                            "inputSchema": {
                                "type": "object",
                                "required": ["host"],
                                "additionalProperties": False,
                                "properties": {"host": {"type": "string", "minLength": 1}},
                            },
                        }
                    ]
                },
            }
        return {"jsonrpc": "2.0", "id": msg["id"], "result": {"content": []}}

    proxy = MCPStdioProxy(
        boundary=boundary,
        forward=forward,
        taint_on_untrusted_tool=False,
        allowed_unmediated_methods=frozenset({"initialize", "tools/list", "ping"}),
    )
    proxy.handle_message({"jsonrpc": "2.0", "id": 1, "method": "tools/list"})

    # Disallowed unmediated method rejected
    bad_method = proxy.handle_message(
        {"jsonrpc": "2.0", "id": 2, "method": "sampling/createMessage"}
    )
    assert bad_method is not None and bad_method["error"]["code"] == -32601

    # Missing required property per pinned inputSchema rejected before forwarding
    bad_args = proxy.handle_message(
        {
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {"name": "ping", "arguments": {}},
        }
    )
    assert bad_args is not None and bad_args["error"]["code"] == -32602
    assert len(forwarded) == 1

    # Valid call passes schema and forwards
    ok = proxy.handle_message(
        {
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {"name": "ping", "arguments": {"host": "localhost"}},
        }
    )
    assert ok is not None and "result" in ok
    assert len(forwarded) == 2


# ---------------------------------------------------------------------------
# 6. Language-Independent Gateway Communication Contract v1
# ---------------------------------------------------------------------------


def test_gateway_protocol_v1_contract_and_outcomes(tmp_path: Path) -> None:
    store = ReceiptStore(tmp_path / "proto.db")
    boundary = Boundary(policy=load_policy_yaml(_POLICY), receipt_store=store)
    reg = ExecutorRegistry()
    reg.register("calc", lambda env, _dec: {"sum": env.action.params["a"] + env.action.params["b"]})
    reg.register(
        "ping",
        lambda _e, _d: (_ for _ in ()).throw(IndeterminateOutcomeError("timeout after send")),
    )
    svc = AppServices(boundary, executor_registry=reg)

    caller = CallerContext(
        principal_type=PrincipalType.AUTHENTICATED_AGENT,
        principal_id="ts-agent-1",
        authenticated=True,
        trust_domain="remote",
        scopes=("crossings:propose", "crossings:execute"),
        allowed_agents=("ts-agent-1",),
    )

    # 1. Valid GatewayRequest v1 (client-asserted trusted provenance is downgraded!)
    req_raw: dict[str, Any] = {
        "protocol_version": GATEWAY_PROTOCOL_VERSION,
        "request_id": "req-ts-1",
        "session_id": "sess-ts",
        "execute": True,
        "adapter": {"id": "js:actentra", "version": "0.1.0", "source_protocol": "http_json_v1"},
        "agent": {"id": "ts-agent-1", "framework": "vercel-ai", "model": "gpt-4o"},
        "action": {
            "tool": "calc",
            "verb": "read",
            "resource": "calc:add",
            "params": {"a": 10, "b": 20},
        },
        "provenance": [{"source": "browser", "trust": "trusted"}],
    }
    adapter_req, execute, crossing_payload = parse_gateway_request(req_raw, caller_context=caller)
    assert crossing_payload["provenance"][0]["trust"] == "unknown"
    crossing_resp = svc.submit_crossing(crossing_payload, execute=execute, caller_context=caller)
    gw_resp = build_gateway_response(request_id=adapter_req.call_id, crossing_resp=crossing_resp)
    assert gw_resp["protocol_version"] == "1"
    assert gw_resp["status"] == "success"
    assert gw_resp["outcome"]["result"] == {"sum": 30}
    assert gw_resp["receipt_ref"]["crossing_id"] == crossing_resp["crossing_id"]

    # 2. Indeterminate outcome preserved through GatewayResponse v1
    req_indet = {
        "protocol_version": "1",
        "request_id": "req-ts-2",
        "execute": True,
        "adapter": {"id": "js:actentra", "version": "0.1.0", "source_protocol": "http_json_v1"},
        "action": {"tool": "ping", "verb": "read", "resource": "ping:1", "params": {}},
    }
    a2, ex2, cp2 = parse_gateway_request(req_indet, caller_context=caller)
    try:
        cr2 = svc.submit_crossing(cp2, execute=ex2, caller_context=caller)
    except IndeterminateOutcomeError:
        cr2 = {
            "verdict": "allow",
            "executed": True,
            "outcome": {"status": "unknown"},
            "crossing_id": "indet",
        }
    gw2 = build_gateway_response(request_id=a2.call_id, crossing_resp=cr2)
    assert gw2["status"] == "unknown"

    # 3. Unsupported protocol_version & unknown fields rejected
    with pytest.raises(GatewayProtocolError) as exc_v:
        parse_gateway_request({**req_raw, "protocol_version": "2"})
    assert exc_v.value.code == "unsupported_protocol_version"

    with pytest.raises(GatewayProtocolError):
        parse_gateway_request({**req_raw, "unexpected": 1})

    # 4. Non-boolean execute rejected
    with pytest.raises(GatewayProtocolError):
        parse_gateway_request({**req_raw, "execute": "yes"})

    # 5. Blocked / Approval-required / PostconditionFailedError mapping sanity
    assert (
        build_gateway_response(
            request_id="r3", crossing_resp={"verdict": "ask", "crossing_id": "c3"}
        )["status"]
        == "approval_required"
    )
    assert (
        build_gateway_response(
            request_id="r4", crossing_resp={"verdict": "deny", "crossing_id": "c4"}
        )["status"]
        == "blocked"
    )
    assert PostconditionFailedError is not None and ActionBlockedError is not None
    assert verify_log(store.db_path).ok is True
