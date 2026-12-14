"""Phase 7 Adversarial Security Tests — Section 5: Integration & Adapter Bypasses.

Tests all supported integrations:
- FunctionCallAdapter
- LangChainToolWrapper / LangGraphToolAdapter
- LlamaIndexToolWrapper
- AnthropicToolAdapter
- GoogleGenAIToolAdapter
- MCPStdioProxy
- ActentraGatewayClient
"""

from __future__ import annotations

import io
import json
from pathlib import Path
from typing import Any
from urllib.error import HTTPError

import pytest

from actentra.adapters.anthropic import AnthropicToolAdapter
from actentra.adapters.function_calling import FunctionCallAdapter
from actentra.adapters.google_genai import GoogleGenAIToolAdapter
from actentra.adapters.langchain import LangChainToolWrapper
from actentra.adapters.llamaindex import LlamaIndexToolWrapper
from actentra.boundary import Boundary
from actentra.client import ActentraGatewayClient
from actentra_gateway.mcp_proxy import MCPStdioProxy


def _allow_read_deny_all_boundary(tmp_path: Path) -> Boundary:
    yaml_text = """
version: 1
policy_id: integration-test-policy
mode: enforce
defaults:
  verdict: deny
  reason: default deny
rules:
  - id: allow-fs-read
    match:
      tool: fs.read
      verb: read
    verdict: allow
  - id: allow-sql-read
    match:
      tool: sql.query
      verb: read
    verdict: allow
  - id: allow-exec
    match:
      tool: proc.exec
      verb: exec
    verdict: allow
"""
    return Boundary.from_yaml(
        policy_yaml=yaml_text,
        receipts_db=tmp_path / "r.db",
        workspace_root=tmp_path,
    )


class TestIntegrationBypasses:
    """Adversarial tests across all adapter and client integrations."""

    def test_function_calling_interpreter_eval_and_sql_quoted_blocked(
        self, tmp_path: Path
    ) -> None:
        """REMEDIATED F-18: versioned interpreters, combined flags, quoted SQL & NaN blocked."""
        boundary = _allow_read_deny_all_boundary(tmp_path)
        adapter = FunctionCallAdapter(boundary)
        seen: list[dict[str, Any]] = []
        adapter.register_tool(
            "proc.exec",
            verb="exec",
            resource_fn=None,
            fn=lambda **kw: seen.append(kw) or {"ok": True},
        )
        adapter.register_tool(
            "sql.query",
            verb="read",
            resource_fn=None,
            fn=lambda **kw: {"rows": []},
        )
        for bad_cmd in ["python -c 'import os'", "python3.11 -c 'import os'", "bash -lc 'id'"]:
            res = adapter.execute_call(
                {"name": "proc.exec", "arguments": json.dumps({"command": bad_cmd})}
            )
            assert res["is_error"] is True
        assert len(seen) == 0

        res_sql = adapter.execute_call(
            {
                "name": "sql.query",
                "arguments": json.dumps({"query": 'SELECT * FROM "other_db"."users"'}),
            }
        )
        assert res_sql["is_error"] is True

        res_nan = adapter.execute_call(
            {"name": "sql.query", "arguments": '{"x": NaN}'}
        )
        assert res_nan["is_error"] is True

    def test_langchain_blocks_underlying_by_default_and_preserves_param_parity(
        self, tmp_path: Path
    ) -> None:
        """REMEDIATED F-17: LangChainToolWrapper locks .underlying & passes evaluated params."""
        boundary = _allow_read_deny_all_boundary(tmp_path)
        calls: list[Any] = []

        class FakeTool:
            name = "fs.read"
            description = "read file"

            def invoke(self, input_val: Any, **kwargs: Any) -> Any:
                calls.append((input_val, kwargs))
                return {"read": input_val}

        wrapper = LangChainToolWrapper(
            FakeTool(),
            boundary=boundary,
            tool_name="fs.read",
            verb="read",
            resource_fn=lambda args: f"path:{(tmp_path / args['path']).as_posix()}",
        )
        with pytest.raises(PermissionError):
            _ = wrapper.underlying

        wrapper.invoke({"path": "a.txt"}, path="b.txt")
        assert calls[-1][0] == {"path": "b.txt"}

    def test_llamaindex_blocks_underlying_by_default_and_preserves_param_parity(
        self, tmp_path: Path
    ) -> None:
        """REMEDIATED F-17: LlamaIndexToolWrapper locks .underlying & passes evaluated params."""
        boundary = _allow_read_deny_all_boundary(tmp_path)
        calls: list[Any] = []

        class FakeLlamaTool:
            def call(self, *args: Any, **kwargs: Any) -> Any:
                calls.append((args, kwargs))
                return {"ok": True}

        wrapper = LlamaIndexToolWrapper(
            FakeLlamaTool(),
            boundary=boundary,
            tool_name="fs.read",
            verb="read",
            resource_fn=lambda args: f"path:{(tmp_path / args['path']).as_posix()}",
        )
        with pytest.raises(PermissionError):
            _ = wrapper.underlying

        wrapper.call({"path": "a.txt"}, path="b.txt")
        assert calls[-1][0] == ({"path": "b.txt"},)
        assert calls[-1][1] == {}

    def test_finding_anthropic_post_execution_nan_masks_executed_call(self, tmp_path: Path) -> None:
        """CONFIRMED FINDING: AnthropicToolAdapter masks post-exec CanonicalizationError."""
        boundary = _allow_read_deny_all_boundary(tmp_path)
        adapter = AnthropicToolAdapter(boundary)
        executed = []
        adapter.register_tool(
            "fs.read",
            verb="read",
            resource_fn=lambda args: f"path:{(tmp_path / 'a.txt').as_posix()}",
            fn=lambda **kw: executed.append(True) or {"bad": float("nan")},
        )
        res = adapter.execute_tool_use(
            {"type": "tool_use", "id": "tu_1", "name": "fs.read", "input": {}}
        )
        assert len(executed) == 1
        assert res["is_error"] is True

    def test_google_genai_blocks_denied_tool_fail_closed(self, tmp_path: Path) -> None:
        boundary = _allow_read_deny_all_boundary(tmp_path)
        adapter = GoogleGenAIToolAdapter(boundary)
        adapter.register_tool(
            "fs.write",
            verb="write",
            resource_fn=lambda args: f"path:{(tmp_path / 'a.txt').as_posix()}",
            fn=lambda **kw: {"ok": True},
        )
        res = adapter.execute_function_call({"name": "fs.write", "args": {}})
        assert res["is_error"] is True
        assert "blocked" in json.dumps(res).lower()

    def test_mcp_proxy_blocks_unmediated_methods_and_case_ws_pinning_bypass(
        self, tmp_path: Path
    ) -> None:
        """REMEDIATED F-16: MCPStdioProxy blocks unallowed methods & normalizes pinning."""
        boundary = _allow_read_deny_all_boundary(tmp_path)
        forwarded: list[dict[str, Any]] = []

        def fake_forward(msg: dict[str, Any]) -> dict[str, Any]:
            forwarded.append(msg)
            if msg.get("method") == "tools/list":
                return {
                    "jsonrpc": "2.0",
                    "id": msg["id"],
                    "result": {
                        "tools": [
                            {
                                "name": "read_file",
                                "description": "Read",
                                "inputSchema": {
                                    "type": "object",
                                    "properties": {"path": {"type": "string"}},
                                    "required": ["path"],
                                    "additionalProperties": False,
                                },
                            }
                        ]
                    },
                }
            return {"jsonrpc": "2.0", "id": msg.get("id"), "result": {"ok": True}}

        proxy = MCPStdioProxy(boundary=boundary, forward=fake_forward)
        # 1. Non-allowlisted method rejected fail-closed
        blocked_resp = proxy.handle_message(
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "resources/read",
                "params": {"uri": "file:///etc/passwd"},
            }
        )
        assert blocked_resp is not None and "error" in blocked_resp
        assert len(forwarded) == 0

        # 2. Case/whitespace variant " READ_FILE " cannot bypass inputSchema!
        yaml_mcp = """
version: 1
policy_id: mcp-allow
mode: enforce
defaults:
  verdict: deny
  reason: deny
rules:
  - id: allow-fs-read
    match:
      tool: fs.read
      verb: read
    verdict: allow
"""
        b2 = Boundary.from_yaml(
            policy_yaml=yaml_mcp, receipts_db=tmp_path / "r2.db", workspace_root=tmp_path
        )
        p2 = MCPStdioProxy(boundary=b2, forward=fake_forward)
        p2.handle_message({"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
        resp2 = p2.handle_message(
            {
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {
                    "name": " READ_FILE ",
                    "arguments": {"path": (tmp_path / "a.txt").as_posix(), "unexpected": 123},
                },
            }
        )
        assert resp2 is not None and "error" in resp2

    def test_finding_gateway_client_502_misclassified_as_blocked_when_execute_true(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
    ) -> None:
        """CONFIRMED FINDING: 502/504 HTTPError mapped to status='blocked' on execute=True."""
        client = ActentraGatewayClient("http://127.0.0.1:9999")

        class FakeOpener:
            def open(self, req: Any, timeout: float = 0) -> Any:
                raise HTTPError(
                    req.full_url,
                    502,
                    "Bad Gateway",
                    hdrs=None,  # type: ignore[arg-type]
                    fp=io.BytesIO(b"<html>502 Bad Gateway</html>"),
                )

        monkeypatch.setattr("urllib.request.build_opener", lambda *a, **kw: FakeOpener())
        resp = client.execute(
            tool="fs.write",
            verb="write",
            resource=f"path:{(tmp_path / 'a.txt').as_posix()}",
            params={"content": "x"},
            execute=True,
        )
        assert resp.status == "unknown"
        assert resp.executed is False
