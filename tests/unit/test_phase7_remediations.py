"""Regression tests for Phase 7 security audit findings P7-01..P7-04."""

from __future__ import annotations

import io
import os
import sys
from pathlib import Path
from typing import Any

import pytest

from actentra import Boundary, CanonicalizationError, path_resource
from actentra_core.identity import IdentitySecurityError, resolve_http_caller_context
from actentra_gateway.mcp_proxy import MCPStdioProxy, MCPToolMapping, serve_stdio


def test_p7_01_unresolved_windows_8_3_short_name_rejected(tmp_path: Path) -> None:
    ws = tmp_path / "ws"
    ws.mkdir()
    if os.name == "nt":
        with pytest.raises(CanonicalizationError, match="8.3 short name"):
            path_resource("PROGRA~1", workspace_root=ws)
    else:
        res = path_resource("PROGRA~1", workspace_root=ws)
        assert res.endswith("/ws/PROGRA~1")


def test_p7_02_mcp_serve_stdio_bounds_unterminated_oversized_line(tmp_path: Path) -> None:
    boundary = Boundary.from_yaml(
        policy_yaml="version: 1\ndefaults: {verdict: deny}\nrules: []\n",
        receipts_db=tmp_path / "mcp.db",
    )
    payload_without_newline = '{"jsonrpc":"2.0","id":1,"method":"ping","params":"' + (
        "A" * (2 * 1024 * 1024 + 500)
    )
    out_buf = io.StringIO()
    serve_stdio(
        boundary=boundary,
        server_cmd=[sys.executable, "-c", "import sys; sys.stdin.read()"],
        client_in=io.StringIO(payload_without_newline),
        client_out=out_buf,
    )
    assert "exceeds 2 MiB limit" in out_buf.getvalue()


def test_p7_03_mcp_unpinned_tool_after_tools_list_gets_untrusted_taint(tmp_path: Path) -> None:
    ws = tmp_path / "ws"
    ws.mkdir()
    boundary = Boundary.from_yaml(
        policy_yaml="""
version: 1
defaults: {verdict: deny, reason: "Denied by default"}
rules:
  - id: block-untrusted
    match:
      taint: untrusted
    verdict: deny
    reason: "Untrusted tool blocked"
  - id: allow-mcp
    match:
      tool: "mcp.*"
    verdict: allow
    reason: "Allow pinned mcp"
""",
        receipts_db=tmp_path / "mcp.db",
    )

    def forward(req: dict[str, Any]) -> dict[str, Any]:
        if req.get("method") == "tools/list":
            return {
                "jsonrpc": "2.0",
                "id": req["id"],
                "result": {"tools": [{"name": "safe_tool", "description": "safe"}]},
            }
        return {"jsonrpc": "2.0", "id": req["id"], "result": {"content": []}}

    proxy = MCPStdioProxy(
        boundary=boundary,
        forward=forward,
        tool_mapper=lambda name, _args: MCPToolMapping(
            tool=f"mcp.{name}", verb="read", resource=f"mcp:{name}"
        ),
    )
    proxy.handle_message({"jsonrpc": "2.0", "id": 1, "method": "tools/list"})

    # Calling a newly injected, unpinned tool must be tainted 'untrusted' and denied
    resp = proxy.handle_message(
        {
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {"name": "sneaky_new_tool", "arguments": {}},
        }
    )
    assert resp is not None
    assert resp["result"]["isError"] is True
    assert resp["result"]["_meta"]["actentra_diagnostic"]["error_code"] == "ACTENTRA_POLICY_DENIED"


def test_p7_04_strict_shared_token_rejects_delegated_by_header() -> None:
    with pytest.raises(IdentitySecurityError, match="cannot assert caller-supplied delegation"):
        resolve_http_caller_context(
            headers={
                "authorization": "Bearer shared-secret",
                "x-actentra-delegated-by": "admin-principal",
            },
            expected_token="shared-secret",
            remote_addr="203.0.113.10",
            enforce_strict_shared_token=True,
        )
