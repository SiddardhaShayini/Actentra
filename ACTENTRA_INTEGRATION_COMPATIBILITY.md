# Actentra Integration Compatibility Matrix

**Package Version:** `actentra==0.1.0a1`  
**Contract Versions:** `AdapterContract v1`, `GatewayProtocol v1`

Every integration routes through the same canonical security boundary:

`External Input -> Adapter Validation -> AdapterRequest v1 -> normalize_adapter_request() -> PolicyEngine -> ExecutionClaim -> Executor / Worker -> ReceiptStore`

No integration has a privileged policy bypass.

---

## 1. Integration Inventory

| Integration | Entry Point | Category | Supported Versions / Formats | Install Extra | Security Boundary | Status |
|---|---|---|---|---|---|---|
| **OpenAI SDK & Format** | `FunctionCallAdapter` (`execute_call`, `execute_tool_calls`) | Format-compatible + duck-typed SDK dispatcher | OpenAI Chat Completions (`tool_calls`), Responses API (`function_call`), direct dicts | Core (`openai>=1.40` optional `[openai]`) | Mode A (`Boundary.execute_request()`) | **Supported** |
| **Anthropic SDK & Format** | `AnthropicToolAdapter` (`execute_tool_use`, `execute_message_tools`) | Format-compatible + duck-typed SDK dispatcher | Anthropic Messages `tool_use` / `tool_result` blocks & SDK `Message` | Core (`anthropic>=0.34` optional `[anthropic]`) | Mode A (`Boundary.execute_request()`) | **Supported** |
| **Google GenAI SDK & Format** | `GoogleGenAIToolAdapter` (`execute_function_call`, `execute_response_calls`) | Format-compatible + duck-typed SDK dispatcher | `google-genai` `FunctionCall` / `function_response` & `GenerateContentResponse` | Core (`google-genai>=1.0` optional `[google-genai]`) | Mode A (`Boundary.execute_request()`) | **Supported** |
| **LangChain** | `LangChainToolWrapper`, `wrap_langchain_tool` | Framework wrapper (duck-typed) | `BaseTool` / `StructuredTool` (`.invoke`, `.run`, `__call__`, `args_schema`) | Core (`langchain-core>=0.3` optional `[langchain]`) | Mode A (`Boundary.execute_request()`) | **Supported** |
| **LangGraph** | `LangGraphToolAdapter`, `wrap_langgraph_tools` | Framework `ToolNode`-compatible dispatcher | LangGraph `{"messages": [...]}` state & `tool_calls` -> `ToolMessage` dicts | Core (`langgraph>=0.2` optional `[langgraph]`) | Mode A (`Boundary.execute_request()`) | **Supported** |
| **LlamaIndex** | `LlamaIndexToolWrapper`, `wrap_llamaindex_tool` | Framework wrapper (duck-typed) | `FunctionTool` / `BaseTool` (`.call`, `__call__`, `metadata.fn_schema`) | Core (`llama-index-core>=0.11` optional `[llamaindex]`) | Mode A (`Boundary.execute_request()`) | **Supported** |
| **MCP (stdio)** | `MCPStdioProxy`, `serve_stdio`, `actentra mcp-proxy` | Protocol adapter | JSON-RPC 2.0 MCP stdio (`tools/list` pinning, `tools/call`) | Core | Mode A (`Boundary.execute_request()`) | **Supported** |
| **MCP (Streamable HTTP)** | `MCPStreamableHTTPHandler` (`POST /v1/mcp`, `DELETE /v1/mcp`) | Protocol adapter over HTTP Gateway | MCP Streamable HTTP (`2025-03-26` JSON-RPC request/response + `Mcp-Session-Id`) | Core | Mode B HTTP auth + `Boundary.execute_request()` | **Supported** |
| **GatewayProtocol v1 (Server)** | `POST /v1/protocol/execute` (`protocol.py`, `http_service.py`) | Remote gateway protocol | `GATEWAY_PROTOCOL_VERSION = "1"` | Core | Mode B (`ExecutionBroker` / `AppServices`) | **Supported** |
| **Python Gateway Client** | `ActentraGatewayClient` (`actentra.client`) | Remote gateway client | `GatewayProtocol v1` over HTTP/HTTPS (Bearer / API Key / mTLS) | Core (stdlib only) | Remote Mode B enforcement | **Supported** |
| **TypeScript Gateway Client** | `@actentra/gateway-client` (`clients/typescript/`) | Remote gateway client | `GatewayProtocol v1` via `fetch` (Node.js >= 18) | Standalone TS/JS (`clients/typescript`) | Remote Mode B enforcement | **Supported** |
| **CrewAI / AutoGen / PydanticAI / Haystack** | — | — | Use `FunctionCallAdapter` or `GatewayProtocol v1` | — | — | **Deferred** (no dedicated wrapper) |

---

## 2. Guarantees vs. Honest Limitations

- **Native SDK vs. Format/Wrapper Distinction:**
  - `FunctionCallAdapter`, `AnthropicToolAdapter`, and `GoogleGenAIToolAdapter` mediate **tool-call payloads and SDK response objects**. They do **not** monkey-patch HTTP clients or wrap model inference calls.
  - `LangChainToolWrapper`, `LangGraphToolAdapter`, and `LlamaIndexToolWrapper` wrap tool objects explicitly; they do **not** monkey-patch global framework internals.
- **Mode A vs. Mode B:**
  - Mode A (in-process Python wrappers) cannot isolate against malicious Python code in the same process that retains a direct reference to an unwrapped tool. Set `allow_underlying_access=False` to block `.underlying` access on wrapped tools, and use Mode B (`ExecutionBroker` + `GatewayProtocol v1`) when OS-level process isolation is required.
- **MCP Scope:**
  - `MCPStreamableHTTPHandler` supports synchronous `application/json` JSON-RPC responses and `202 Accepted` notifications with `Mcp-Session-Id` principal binding; server-initiated SSE push streams are not implemented.
  - `serve_stdio` spawns the downstream MCP server without `shell=True`, but does not OS-sandbox the downstream process.
- **Optional Dependencies:**
  - Core `actentra` requires only `PyYAML`, `cryptography`, and `typer`. All framework/provider extras (`[openai]`, `[anthropic]`, `[google-genai]`, `[langchain]`, `[langgraph]`, `[llamaindex]`) are strictly optional.
