# MCP Integration Guide (`MCPStdioProxy`)

Actentra includes `MCPStdioProxy` (`gateway/actentra_gateway/mcp_proxy.py`) and the `actentra mcp-proxy` CLI command to mediate JSON-RPC 2.0 Model Context Protocol (MCP) traffic over stdio between an MCP client (host/agent) and a downstream MCP server.

---

## 1. What `MCPStdioProxy` Enforces

- **Tool-Call Mediation (`tools/call`):** Every `tools/call` request is mapped to `(tool, verb, resource)` and evaluated through `Boundary.execute(...)` before forwarding to the downstream MCP server.
- **Tool-Definition Pinning (`tools/list`):** On the first `tools/list` response, Actentra computes and pins a SHA-256 digest of each tool's definition (`_pinned_tool_hashes`). Subsequent `tools/list` responses that mutate a tool's description or schema are rejected fail-closed with `mcp:tool-definition-changed` (mitigating rug-pull / tool-poisoning attacks).
- **Safe Subprocess Launch:** `serve_stdio` spawns the downstream MCP server via `subprocess.Popen(server_cmd)` **without `shell=True`**.
- **Bounded Framing:** Enforces a 2 MiB per-message JSON-RPC line limit (`_MAX_LINE_BYTES`).
- **Context Propagation:** Reads optional `_meta` fields (`idempotency_key`, `caller_context`, `provenance`) from `tools/call` params.

---

## 2. CLI Usage

Generate a workspace-scoped policy first, then wrap your stdio MCP server command after `--`:

```powershell
actentra init --workspace ./workspace
actentra mcp-proxy --policy actentra.policy.yaml --db .actentra/mcp-receipts.db -- python my_mcp_server.py
```

---

## 3. Python SDK Usage (`MCPStdioProxy`)

You can also embed `MCPStdioProxy` directly in Python with a custom `forward` callable and optional custom `tool_mapper`:

```python
from actentra import Boundary
from actentra_gateway.mcp_proxy import MCPStdioProxy, MCPToolMapping

def custom_mapper(name: str, arguments: dict) -> MCPToolMapping:
    return MCPToolMapping(tool=f"mcp.{name}", verb="read", resource=f"mcp:{name}")

proxy = MCPStdioProxy(
    boundary=boundary,
    forward=downstream_forward_fn,
    tool_mapper=custom_mapper,  # optional; defaults to default_mcp_tool_mapper
)
response = proxy.handle_message(jsonrpc_request)
```

See the runnable example:
```powershell
actentra examples run mcp_stdio_example
```

---

## 4. Default Tool Mapping & Limitations

`default_mcp_tool_mapper` maps common MCP tool names (`read_file`, `list_dir`, `write_file`, `delete_file`, `http_get`, `http_post`, `sql_query`, `run_command`) to Actentra `(tool, verb)` pairs (e.g., `fs.read`, `fs.write`, `http.get`, `sql.execute`, `shell.exec`), and falls back to `mcp.<name>` with resource `mcp:<name>` for unknown tools.

**Limitations:**
- `MCPStdioProxy` mediates stdio JSON-RPC; use `MCPStreamableHTTPHandler` (`POST /v1/mcp`, `DELETE /v1/mcp`) on `ActentraHTTPServer` for Streamable HTTP (`2025-03-26`) JSON-RPC transport.
- If a downstream MCP server uses custom argument keys other than `path`/`file_path`/`url`/`query`, supply a custom `tool_mapper` so `resource` is mapped accurately.
- `MCPStdioProxy` governs calls routed through the proxy; it does not OS-sandbox the downstream MCP server process itself.

---

## 5. MCP Streamable HTTP (`POST /v1/mcp` & `DELETE /v1/mcp`)

Attach `MCPStreamableHTTPHandler` to `create_gateway_server(..., mcp_http_handler=handler)` to mediate MCP Streamable HTTP requests over `ActentraHTTPServer`:
- **Transport Authentication & Session Binding:** `initialize` issues an `Mcp-Session-Id` bound to the transport-authenticated `CallerContext.effective_principal_id`. Requests or `DELETE /v1/mcp` from a different principal are rejected with `403`.
- **Fail-Closed Method Allowlist:** Defaults to `{"initialize", "notifications/initialized", "tools/list", "ping"}`; all other unmediated methods return `-32601` unless explicitly allowed.
- **Same Security Core:** Shares `tools/list` SHA-256 pinning, `inputSchema` validation, and `Boundary.execute_request()` with `MCPStdioProxy`. Server-initiated SSE push streams are not implemented.
