"""Actentra gateway adapters (MCP stdio proxy and future local endpoints)."""

from actentra_gateway.broker import ExecutionBroker
from actentra_gateway.demo import (
    GatewayDemoResult,
    HandoffDemoResult,
    run_gateway_demonstration,
    run_handoff_demonstration,
)
from actentra_gateway.http_service import (
    ActentraHTTPHandler,
    ActentraHTTPServer,
    create_gateway_server,
    serve_http,
)
from actentra_gateway.isolation import (
    IsolationGuarantees,
    SandboxViolationError,
    WorkerCapabilityProfile,
    check_tier2_availability,
    select_tier1_sandbox,
)
from actentra_gateway.mcp_proxy import (
    MCPStdioProxy,
    MCPStreamableHTTPHandler,
    MCPToolMapping,
    default_mcp_tool_mapper,
)
from actentra_gateway.protocol import (
    GATEWAY_PROTOCOL_VERSION,
    GatewayProtocolError,
    build_gateway_response,
    parse_gateway_request,
)

__all__ = [
    "ActentraHTTPHandler",
    "ActentraHTTPServer",
    "ExecutionBroker",
    "GATEWAY_PROTOCOL_VERSION",
    "GatewayDemoResult",
    "GatewayProtocolError",
    "HandoffDemoResult",
    "IsolationGuarantees",
    "MCPStdioProxy",
    "MCPStreamableHTTPHandler",
    "MCPToolMapping",
    "SandboxViolationError",
    "WorkerCapabilityProfile",
    "build_gateway_response",
    "check_tier2_availability",
    "create_gateway_server",
    "default_mcp_tool_mapper",
    "parse_gateway_request",
    "run_gateway_demonstration",
    "run_handoff_demonstration",
    "select_tier1_sandbox",
    "serve_http",
]
