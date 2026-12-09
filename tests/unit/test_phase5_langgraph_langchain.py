"""Phase 5 tests for LangChain & LangGraph adapter hardening and conformance."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from actentra import (
    Boundary,
    FunctionCallAdapter,
    LangChainToolWrapper,
    LangGraphToolAdapter,
    ProvenanceItem,
    path_resource,
    wrap_langchain_tool,
    wrap_langgraph_tools,
)
from actentra_core.adapters import AdapterValidationError
from actentra_core.identity import CallerContext, CredentialMetadata, DelegationGrant, PrincipalType
from actentra_core.verdict import Decision, Verdict


class _MockPydanticSchema:
    @staticmethod
    def model_json_schema() -> dict[str, Any]:
        return {
            "title": "ReadInput",
            "type": "object",
            "required": ["path"],
            "additionalProperties": False,
            "properties": {
                "path": {"type": "string", "minLength": 1},
                "encoding": {"anyOf": [{"type": "string"}, {"type": "null"}]},
            },
        }


class _StructuredToolLike:
    name = "read_file"
    description = "Read a workspace file"
    args_schema = _MockPydanticSchema

    def __init__(self, workspace: Path) -> None:
        self._workspace = workspace
        self.calls: list[dict[str, Any]] = []

    def invoke(self, input: dict[str, Any], config: Any = None) -> str:
        del config
        self.calls.append(dict(input))
        return (self._workspace / str(input["path"])).read_text(encoding="utf-8")


def _make_boundary(tmp_path: Path, *, approval_cb: Any = None) -> tuple[Boundary, Path]:
    ws = (tmp_path / "ws").resolve()
    ws.mkdir(parents=True, exist_ok=True)
    (ws / "note.txt").write_text("hello phase5", encoding="utf-8")
    ws_prefix = path_resource(ws).removeprefix("path:")
    policy_yaml = f"""
version: 1
policy_id: phase5-lg-test
mode: enforce
defaults:
  verdict: deny
  reason: "Default deny"
rules:
  - id: allow-read
    match:
      tool: read_file
      verb: read
      resource: "path:{ws_prefix}/**"
    verdict: allow
    reason: "Allow workspace read"
  - id: ask-write
    match:
      tool: write_file
      verb: write
      resource: "path:{ws_prefix}/**"
    verdict: ask
    reason: "Require approval for write"
"""
    boundary = Boundary.from_yaml(
        policy_yaml=policy_yaml,
        receipts_db=tmp_path / "receipts.db",
        workspace_root=ws,
        approval_callback=approval_cb,
    )
    return boundary, ws


def test_langchain_auto_extracts_args_schema_and_blocks_underlying(tmp_path: Path) -> None:
    boundary, ws = _make_boundary(tmp_path)
    raw = _StructuredToolLike(ws)
    wrapped = wrap_langchain_tool(
        raw,
        boundary,
        verb="read",
        resource_fn=lambda args: path_resource(args["path"], workspace_root=ws),
        allow_underlying_access=False,
    )
    assert wrapped.input_schema is not None
    with pytest.raises(PermissionError, match="underlying is disabled"):
        _ = wrapped.underlying

    # Valid invocation succeeds
    assert wrapped.invoke({"path": "note.txt"}) == "hello phase5"
    assert len(raw.calls) == 1

    # Schema violation (missing required path / unknown field) fails closed before execution
    with pytest.raises(AdapterValidationError) as exc_info:
        wrapped.invoke({"path": "note.txt", "extra": "bad"})
    assert exc_info.value.code == "schema_validation_failed"
    assert len(raw.calls) == 1


def test_langgraph_tool_node_allows_blocks_approves_and_preserves_outcomes(
    tmp_path: Path,
) -> None:
    approved_calls: list[str] = []

    def approve_cb(envelope: Any, decision: Decision) -> bool:
        approved_calls.append(envelope.action.tool)
        return decision.verdict == Verdict.ASK

    boundary, ws = _make_boundary(tmp_path, approval_cb=approve_cb)
    read_tool = _StructuredToolLike(ws)
    read_wrapped = LangChainToolWrapper(
        read_tool,
        boundary,
        verb="read",
        resource_fn=lambda args: path_resource(args["path"], workspace_root=ws),
        allow_underlying_access=False,
    )

    def write_fn(path: str, content: str) -> str:
        (ws / path).write_text(content, encoding="utf-8")
        return "written"

    write_wrapped = LangChainToolWrapper(
        write_fn,
        boundary,
        tool_name="write_file",
        verb="write",
        resource_fn=lambda args: path_resource(args["path"], workspace_root=ws),
        allow_underlying_access=False,
    )

    def delete_fn(path: str) -> str:
        return f"deleted {path}"

    delete_wrapped = LangChainToolWrapper(
        delete_fn,
        boundary,
        tool_name="delete_file",
        verb="delete",
        resource_fn=lambda args: path_resource(args["path"], workspace_root=ws),
        allow_underlying_access=False,
    )

    node: LangGraphToolAdapter = wrap_langgraph_tools(
        [read_wrapped, write_wrapped, delete_wrapped], boundary
    )
    state = {
        "messages": [
            {
                "role": "assistant",
                "tool_calls": [
                    {"id": "call_1", "name": "read_file", "args": {"path": "note.txt"}},
                    {
                        "id": "call_2",
                        "name": "write_file",
                        "args": {"path": "out.txt", "content": "ok"},
                    },
                    {"id": "call_3", "name": "delete_file", "args": {"path": "note.txt"}},
                    {"id": "call_4", "name": "unknown_tool", "args": {}},
                    {"id": "call_5", "name": "read_file", "args": "not-a-dict"},
                ],
            }
        ]
    }
    out = node.invoke(state)
    msgs = out["messages"]
    assert len(msgs) == 5

    # 1. Allowed read
    assert msgs[0]["status"] == "success"
    assert msgs[0]["tool_call_id"] == "call_1"
    assert msgs[0]["content"] == "hello phase5"

    # 2. Approval-gated write
    assert msgs[1]["status"] == "success"
    assert msgs[1]["content"] == "written"
    assert approved_calls == ["write_file"]

    # 3. Policy-blocked traversal
    assert msgs[2]["status"] == "error"
    assert "Blocked by Actentra policy" in json.loads(msgs[2]["content"])["error"]

    # 4. Unregistered tool fail-closed
    assert msgs[3]["status"] == "error"
    assert "not registered" in json.loads(msgs[3]["content"])["error"]

    # 5. Non-dict args rejected without {} coercion
    assert msgs[4]["status"] == "error"
    assert "expected dict" in json.loads(msgs[4]["content"])["error"]


def test_langgraph_unknown_outcome_and_delegation_enforcement(tmp_path: Path) -> None:
    ws = (tmp_path / "ws").resolve()
    ws.mkdir(parents=True, exist_ok=True)
    ws_prefix = path_resource(ws).removeprefix("path:")
    policy_yaml = f"""
version: 1
policy_id: phase5-lg-outcome
mode: enforce
defaults:
  verdict: deny
  reason: "Default deny"
rules:
  - id: allow-write
    match:
      tool: write_file
      verb: write
      resource: "path:{ws_prefix}/**"
    verdict: allow
    reason: "Allow write"
"""
    boundary = Boundary.from_yaml(
        policy_yaml=policy_yaml,
        receipts_db=tmp_path / "receipts.db",
        workspace_root=ws,
    )

    # Tool returns success without writing expected file -> postcondition unknown/failure
    def no_op_write(path: str) -> str:
        return "pretended"

    wrapped = wrap_langchain_tool(
        no_op_write,
        boundary,
        tool_name="write_file",
        verb="write",
        resource_fn=lambda args: path_resource(args["path"], workspace_root=ws),
        allow_underlying_access=False,
    )
    node = wrap_langgraph_tools([wrapped], boundary)
    out = node([{"id": "call_post", "name": "write_file", "args": {"path": "missing.txt"}}])
    msg = out["messages"][0]
    assert msg["status"] == "error"
    payload = json.loads(msg["content"])
    assert "Postcondition verification" in payload["error"]
    assert payload["outcome_status"] in ("failure", "unknown")

    # Delegation scope denial
    grant = DelegationGrant(
        grant_id="grant-1",
        delegator_id="user:alice",
        delegatee_id="agent:worker",
        allowed_agents=("agent:worker",),
        scopes=("crossings:execute",),
        allowed_tools=("read_file",),
    )
    ctx = CallerContext(
        principal_id="agent:worker",
        principal_type=PrincipalType.DELEGATED_AGENT,
        authenticated=True,
        trust_domain="local.test",
        scopes=("crossings:execute",),
        allowed_agents=("default-agent", "agent:worker"),
        delegated_by="user:alice",
        delegation_grant_id="grant-1",
        credential=CredentialMetadata(auth_method="signed_token", issuer="actentra-test"),
        delegation_grant=grant,
    )
    out_deleg = node.execute_tool_call(
        {"id": "call_del", "name": "write_file", "args": {"path": "x.txt"}},
        caller_context=ctx,
        provenance=[ProvenanceItem(source="user:alice", trust="trusted")],
    )
    assert out_deleg["status"] == "error"


def test_langgraph_matches_function_call_canonical_hash(tmp_path: Path) -> None:
    boundary, ws = _make_boundary(tmp_path)
    raw = _StructuredToolLike(ws)
    lg_node = wrap_langgraph_tools(
        [
            LangChainToolWrapper(
                raw,
                boundary,
                verb="read",
                resource_fn=lambda args: path_resource(args["path"], workspace_root=ws),
                allow_underlying_access=False,
            )
        ],
        boundary,
    )
    fc = FunctionCallAdapter(boundary)
    fc.register_tool(
        "read_file",
        lambda path: (ws / path).read_text(encoding="utf-8"),
        verb="read",
        resource_fn=lambda args: path_resource(args["path"], workspace_root=ws),
    )

    lg_res = lg_node([{"id": "c1", "name": "read_file", "args": {"path": "note.txt"}}])
    fc_res = fc.execute_call({"id": "c2", "name": "read_file", "arguments": {"path": "note.txt"}})
    assert lg_res["messages"][0]["status"] == "success"
    assert fc_res["is_error"] is False

    receipts, _total = boundary.receipt_store.query_records(limit=10)
    assert len(receipts) >= 2
    assert receipts[0].canonical_hash == receipts[1].canonical_hash
