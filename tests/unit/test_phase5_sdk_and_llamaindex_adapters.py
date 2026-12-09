"""Phase 5 tests for OpenAI/Anthropic SDK dispatchers, Google GenAI, and LlamaIndex."""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import pytest

from actentra import (
    AnthropicToolAdapter,
    Boundary,
    FunctionCallAdapter,
    GoogleGenAIToolAdapter,
    LlamaIndexToolWrapper,
    path_resource,
    wrap_llamaindex_tool,
)
from actentra_core.adapters import AdapterValidationError


@dataclass
class _MockOpenAIFn:
    name: str
    arguments: str


@dataclass
class _MockOpenAIToolCall:
    id: str
    function: _MockOpenAIFn
    type: str = "function"


@dataclass
class _MockOpenAIMessage:
    tool_calls: list[_MockOpenAIToolCall]


@dataclass
class _MockOpenAIChoice:
    message: _MockOpenAIMessage


@dataclass
class _MockChatCompletion:
    choices: list[_MockOpenAIChoice]


@dataclass
class _MockAnthropicToolUseBlock:
    id: str
    name: str
    input: dict[str, Any]
    type: str = "tool_use"


@dataclass
class _MockAnthropicMessage:
    content: list[Any]


@dataclass
class _MockGenAIFunctionCall:
    id: str
    name: str
    args: Any


@dataclass
class _MockGenAIResponse:
    function_calls: list[_MockGenAIFunctionCall]


class _MockLlamaSchema:
    @staticmethod
    def model_json_schema() -> dict[str, Any]:
        return {
            "type": "object",
            "required": ["path"],
            "additionalProperties": False,
            "properties": {"path": {"type": "string", "minLength": 1}},
        }


@dataclass
class _MockLlamaMetadata:
    name: str
    description: str
    fn_schema: Any = _MockLlamaSchema


class _MockLlamaTool:
    def __init__(self, workspace: Path) -> None:
        self.metadata = _MockLlamaMetadata(name="read_file", description="Read workspace file")
        self._ws = workspace
        self.calls: list[str] = []

    def call(self, path: str) -> str:
        self.calls.append(path)
        return (self._ws / path).read_text(encoding="utf-8")


def _make_boundary(tmp_path: Path) -> tuple[Boundary, Path]:
    ws = (tmp_path / "ws").resolve()
    ws.mkdir(parents=True, exist_ok=True)
    (ws / "doc.txt").write_text("actentra-phase5", encoding="utf-8")
    ws_prefix = path_resource(ws).removeprefix("path:")
    policy_yaml = f"""
version: 1
policy_id: phase5-adapters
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
  - id: allow-write
    match:
      tool: write_file
      verb: write
      resource: "path:{ws_prefix}/**"
    verdict: allow
    reason: "Allow workspace write"
"""
    boundary = Boundary.from_yaml(
        policy_yaml=policy_yaml,
        receipts_db=tmp_path / "receipts.db",
        workspace_root=ws,
    )
    return boundary, ws


def test_openai_sdk_batch_dispatcher(tmp_path: Path) -> None:
    boundary, ws = _make_boundary(tmp_path)
    adapter = FunctionCallAdapter(boundary)
    adapter.register_tool(
        "read_file",
        lambda path: (ws / path).read_text(encoding="utf-8"),
        verb="read",
        resource_fn=lambda args: path_resource(args["path"], workspace_root=ws),
    )

    completion = _MockChatCompletion(
        choices=[
            _MockOpenAIChoice(
                message=_MockOpenAIMessage(
                    tool_calls=[
                        _MockOpenAIToolCall(
                            id="call_ok",
                            function=_MockOpenAIFn(
                                name="read_file", arguments='{"path": "doc.txt"}'
                            ),
                        ),
                        _MockOpenAIToolCall(
                            id="call_dup",
                            function=_MockOpenAIFn(
                                name="read_file", arguments='{"path": "doc.txt", "path": "x"}'
                            ),
                        ),
                    ]
                )
            )
        ]
    )
    results = adapter.execute_tool_calls(completion)
    assert len(results) == 2
    assert results[0]["is_error"] is False
    assert results[0]["content"] == "actentra-phase5"
    assert results[1]["is_error"] is True
    assert "Duplicate JSON key" in results[1]["content"]


def test_anthropic_sdk_message_dispatcher_and_outcome_summary(tmp_path: Path) -> None:
    boundary, ws = _make_boundary(tmp_path)
    adapter = AnthropicToolAdapter(boundary)
    adapter.register_tool(
        "read_file",
        lambda path: (ws / path).read_text(encoding="utf-8"),
        verb="read",
        resource_fn=lambda args: path_resource(args["path"], workspace_root=ws),
    )
    adapter.register_tool(
        "write_file",
        lambda path: "no-op",
        verb="write",
        resource_fn=lambda args: path_resource(args["path"], workspace_root=ws),
    )

    msg = _MockAnthropicMessage(
        content=[
            {"type": "text", "text": "Checking file"},
            _MockAnthropicToolUseBlock(id="tu_1", name="read_file", input={"path": "doc.txt"}),
            _MockAnthropicToolUseBlock(
                id="tu_2", name="write_file", input={"path": "missing.txt"}
            ),
        ]
    )
    results = adapter.execute_message_tools(msg)
    assert len(results) == 2
    assert results[0]["is_error"] is False
    assert results[0]["content"] == "actentra-phase5"

    assert results[1]["is_error"] is True
    err_payload = json.loads(results[1]["content"])
    assert err_payload["outcome_status"] in ("failure", "unknown")


def test_google_genai_adapter_and_security_controls(tmp_path: Path) -> None:
    boundary, ws = _make_boundary(tmp_path)
    adapter = GoogleGenAIToolAdapter(boundary)
    adapter.register_tool(
        "read_file",
        lambda path: (ws / path).read_text(encoding="utf-8"),
        verb="read",
        resource_fn=lambda args: path_resource(args["path"], workspace_root=ws),
        input_schema={
            "type": "object",
            "required": ["path"],
            "additionalProperties": False,
            "properties": {"path": {"type": "string", "minLength": 1}},
        },
    )
    adapter.register_tool(
        "delete_file",
        lambda path: "deleted",
        verb="delete",
        resource_fn=lambda args: path_resource(args["path"], workspace_root=ws),
    )

    resp = _MockGenAIResponse(
        function_calls=[
            _MockGenAIFunctionCall(id="g1", name="read_file", args={"path": "doc.txt"}),
            _MockGenAIFunctionCall(id="g2", name="delete_file", args={"path": "doc.txt"}),
            _MockGenAIFunctionCall(id="g3", name="read_file", args="bad-args"),
            _MockGenAIFunctionCall(
                id="g4", name="read_file", args={"path": "doc.txt", "extra": 1}
            ),
        ]
    )
    out = adapter.execute_response_calls(resp)
    assert len(out) == 4
    assert out[0]["is_error"] is False
    assert out[0]["function_response"]["response"] == {"result": "actentra-phase5"}

    assert out[1]["is_error"] is True
    assert out[1]["function_response"]["response"]["status"] == "blocked"

    assert out[2]["is_error"] is True
    assert out[2]["function_response"]["response"]["status"] == "validation_failed"

    assert out[3]["is_error"] is True
    assert out[3]["function_response"]["response"]["status"] == "validation_failed"


def test_llamaindex_wrapper_and_cross_adapter_equivalence(tmp_path: Path) -> None:
    boundary, ws = _make_boundary(tmp_path)
    raw = _MockLlamaTool(ws)
    wrapped: LlamaIndexToolWrapper = wrap_llamaindex_tool(
        raw,
        boundary,
        verb="read",
        resource_fn=lambda args: path_resource(args["path"], workspace_root=ws),
        allow_underlying_access=False,
    )
    assert wrapped.input_schema is not None
    with pytest.raises(PermissionError, match="underlying is disabled"):
        _ = wrapped.underlying

    assert wrapped.call(path="doc.txt") == "actentra-phase5"
    with pytest.raises(AdapterValidationError) as exc_info:
        wrapped.call(path="doc.txt", extra="bad")
    assert exc_info.value.code == "schema_validation_failed"
    assert len(raw.calls) == 1

    # Compare canonical_hash with GoogleGenAIToolAdapter for the same logical action
    genai = GoogleGenAIToolAdapter(boundary)
    genai.register_tool(
        "read_file",
        lambda path: (ws / path).read_text(encoding="utf-8"),
        verb="read",
        resource_fn=lambda args: path_resource(args["path"], workspace_root=ws),
    )
    g_res = genai.execute_function_call(
        {"id": "g_eq", "name": "read_file", "args": {"path": "doc.txt"}}
    )
    assert g_res["is_error"] is False

    records, _ = boundary.receipt_store.query_records(limit=10)
    assert len(records) >= 2
    assert records[0].canonical_hash == records[1].canonical_hash
