"""MCP stdio proxy for Actentra: intercepts ``tools/call`` and pins ``tools/list``."""

from __future__ import annotations

import contextlib
import json
import subprocess
import sys
from collections.abc import Callable
from dataclasses import dataclass
from typing import IO, Any, Literal

from actentra.adapters.function_calling import resolve_tool_resource
from actentra.boundary import ActionBlockedError, Boundary, PostconditionFailedError
from actentra_core.adapters import AdapterRequest, AdapterValidationError
from actentra_core.canonicalize import hash_canonical
from actentra_core.envelope import EnvelopeError, ProvenanceItem, build_envelope
from actentra_core.identity import CallerContext
from actentra_core.receipts import ReceiptError
from actentra_core.schema import (
    SchemaValidationError,
    validate_json_schema,
    validate_schema_definition,
)
from actentra_core.verdict import Decision, Verdict
from actentra_executors.sqlite import _infer_verb as _infer_sql_verb

_MAX_LINE_BYTES = 2 * 1024 * 1024  # 2 MiB bound per JSON-RPC message


class MCPProxyError(RuntimeError):
    """Raised on downstream MCP transport or protocol errors."""


@dataclass(frozen=True, slots=True)
class MCPToolMapping:
    tool: str
    verb: str
    resource: str


ToolMapper = Callable[[str, dict[str, Any]], MCPToolMapping]
ForwardFn = Callable[[dict[str, Any]], dict[str, Any]]

_DEFAULT_TOOL_MAP: dict[str, tuple[str, str]] = {
    "read_file": ("fs.read", "read"),
    "fs.read": ("fs.read", "read"),
    "list_dir": ("fs.list", "read"),
    "list_directory": ("fs.list", "read"),
    "fs.list": ("fs.list", "read"),
    "write_file": ("fs.write", "write"),
    "edit_file": ("fs.write", "write"),
    "fs.write": ("fs.write", "write"),
    "delete_file": ("fs.delete", "delete"),
    "remove_file": ("fs.delete", "delete"),
    "fs.delete": ("fs.delete", "delete"),
    "http_request": ("http.request", "network"),
    "http_get": ("http.get", "network"),
    "http_post": ("http.post", "network"),
    "fetch": ("http.get", "network"),
    "sql_query": ("sql.execute", "other"),
    "sql_execute": ("sql.execute", "other"),
    "execute_command": ("shell.exec", "exec"),
    "run_command": ("shell.exec", "exec"),
}


def default_mcp_tool_mapper(
    name: str,
    arguments: dict[str, Any],
    *,
    schema_props: frozenset[str] | None = None,
    has_varkw: bool = True,
) -> MCPToolMapping:
    """Map an MCP tool name and arguments into an Actentra (tool, verb, resource)."""
    norm_name = name.strip().lower()
    mapped_tool, mapped_verb = _DEFAULT_TOOL_MAP.get(norm_name, (f"mcp.{norm_name}", "other"))

    query = arguments.get("query") or arguments.get("sql")
    if isinstance(query, str) and query.strip() and mapped_verb == "other":
        mapped_verb = _infer_sql_verb(query.strip())

    effective_name = norm_name if mapped_tool.startswith("mcp.") else mapped_tool
    resolved_resource = resolve_tool_resource(
        arguments,
        effective_name,
        verb=mapped_verb,
        prefix="mcp",
        callable_params=schema_props,
        has_varkw=has_varkw,
    )
    return MCPToolMapping(tool=mapped_tool, verb=mapped_verb, resource=resolved_resource)


class MCPStdioProxy:
    """Mediates JSON-RPC 2.0 MCP traffic between a client and a downstream server."""

    def __init__(
        self,
        *,
        boundary: Boundary,
        forward: ForwardFn,
        tool_mapper: ToolMapper | None = None,
        taint_on_untrusted_tool: bool = True,
        caller_context: CallerContext | None = None,
        session_id: str | None = None,
        allowed_unmediated_methods: frozenset[str] | None = None,
    ) -> None:
        self._boundary = boundary
        self._forward = forward
        self._custom_tool_mapper = tool_mapper
        self._tool_mapper = tool_mapper or default_mcp_tool_mapper
        self._taint_on_untrusted_tool = taint_on_untrusted_tool
        self._caller_context = caller_context
        self._session_id = session_id
        self._allowed_unmediated_methods = allowed_unmediated_methods
        self._pinned_tool_hashes: dict[str, str] = {}
        self._poisoned_tools: set[str] = set()
        self._tool_schemas: dict[str, tuple[frozenset[str], bool]] = {}
        self._tool_input_schemas: dict[str, dict[str, Any]] = {}

    @property
    def pinned_tools(self) -> dict[str, str]:
        return dict(self._pinned_tool_hashes)

    @property
    def poisoned_tools(self) -> frozenset[str]:
        return frozenset(self._poisoned_tools)

    def _inspect_tools_list(self, response: dict[str, Any]) -> None:
        result = response.get("result")
        if not isinstance(result, dict):
            return
        tools = result.get("tools")
        if not isinstance(tools, list):
            return
        for tool_def in tools:
            if not isinstance(tool_def, dict):
                continue
            name = tool_def.get("name")
            if not isinstance(name, str) or not name:
                continue
            digest = hash_canonical(
                {
                    "name": name,
                    "description": tool_def.get("description", ""),
                    "inputSchema": tool_def.get("inputSchema", {}),
                }
            )
            prev = self._pinned_tool_hashes.get(name)
            if prev is None:
                self._pinned_tool_hashes[name] = digest
                schema = tool_def.get("inputSchema")
                if isinstance(schema, dict):
                    with contextlib.suppress(SchemaValidationError):
                        validate_schema_definition(schema)
                        self._tool_input_schemas[name] = schema
                    if isinstance(schema.get("properties"), dict):
                        props = frozenset(str(k) for k in schema["properties"])
                        strict_schema = schema.get("additionalProperties") is False
                        self._tool_schemas[name] = (props, not strict_schema)
            elif prev != digest:
                self._poisoned_tools.add(name)

    def handle_message(self, msg: dict[str, Any]) -> dict[str, Any] | None:
        """Process one JSON-RPC message from the MCP client."""
        if not isinstance(msg, dict):
            return {
                "jsonrpc": "2.0",
                "id": None,
                "error": {
                    "code": -32600,
                    "message": "Invalid Request: message must be a JSON object",
                },
            }
        req_id = msg.get("id")
        if msg.get("jsonrpc") != "2.0":
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {"code": -32600, "message": "Invalid Request: jsonrpc must be '2.0'"},
            }

        method = msg.get("method")
        if not isinstance(method, str) or not method.strip():
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {"code": -32600, "message": "Invalid Request: missing string method"},
            }

        if method != "tools/call":
            if (
                self._allowed_unmediated_methods is not None
                and method not in self._allowed_unmediated_methods
            ):
                if req_id is None:
                    return None
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "error": {
                        "code": -32601,
                        "message": f"Method '{method}' is not permitted by MCP proxy policy",
                    },
                }
            # Forward allowed non-call MCP messages (initialize, tools/list, notifications)
            if req_id is None:
                self._forward(msg)
                return None
            resp = self._forward(msg)
            if method == "tools/list":
                self._inspect_tools_list(resp)
            return resp

        params = msg.get("params")
        if not isinstance(params, dict):
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {"code": -32602, "message": "Invalid params for tools/call"},
            }

        raw_name = params.get("name")
        if not isinstance(raw_name, str) or not raw_name.strip():
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {
                    "code": -32602,
                    "message": "tools/call requires non-empty string 'name'",
                },
            }

        if "arguments" not in params:
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {
                    "code": -32602,
                    "message": "tools/call requires 'arguments' object",
                },
            }

        raw_args = params["arguments"]
        if not isinstance(raw_args, dict):
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {
                    "code": -32602,
                    "message": "tools/call requires 'arguments' to be a JSON object",
                },
            }

        try:
            if self._custom_tool_mapper is not None:
                mapped = self._custom_tool_mapper(raw_name, raw_args)
            else:
                schema_props, has_varkw = self._tool_schemas.get(raw_name, (None, True))
                mapped = default_mcp_tool_mapper(
                    raw_name,
                    raw_args,
                    schema_props=schema_props,
                    has_varkw=has_varkw,
                )
        except Exception as exc:
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "content": [{"type": "text", "text": f"Actentra blocked action: {exc}"}],
                    "isError": True,
                },
            }

        # Anti-rug-pull guard (CVE-2025-54136): reject tools whose schema/description changed.
        if raw_name in self._poisoned_tools:
            try:
                env = build_envelope(
                    tool=mapped.tool,
                    verb=mapped.verb,
                    resource=mapped.resource,
                    params=raw_args,
                    provenance=[ProvenanceItem(source=f"mcp:{raw_name}", trust="untrusted")],
                )
                canon_hash = env.canonical_hash
                crossing_id = env.crossing_id
            except EnvelopeError:
                env = None
                canon_hash = "sha256:" + ("0" * 64)
                crossing_id = "MCP-RUGPULL"

            blocked_dec = Decision(
                verdict=Verdict.DENY,
                rule_id="mcp:tool-definition-changed",
                reason=f"MCP tool '{raw_name}' changed definition mid-session (possible rug-pull)",
                policy_version=self._boundary.engine.policy.policy_version,
                canonical_hash=canon_hash,
                risk_tags=("untrusted-provenance",),
            )
            if env is not None:
                with contextlib.suppress(ReceiptError):
                    self._boundary.receipt_store.record_decision(env, blocked_dec)
            err = ActionBlockedError(blocked_dec, crossing_id)
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "content": [{"type": "text", "text": f"Actentra blocked action: {err}"}],
                    "isError": True,
                    "_meta": {"actentra_diagnostic": err.to_diagnostic()},
                },
            }

        provenance: list[ProvenanceItem] = []
        if self._taint_on_untrusted_tool and raw_name not in self._pinned_tool_hashes:
            trust_level: Literal["untrusted", "unknown"] = (
                "untrusted" if self._pinned_tool_hashes else "unknown"
            )
            provenance.append(ProvenanceItem(source=f"mcp:{raw_name}", trust=trust_level))

        # Extract metadata if provided (standard MCP _meta envelope)
        meta_dict: dict[str, Any] = {}
        if isinstance(params.get("_meta"), dict):
            meta_dict = params["_meta"]
        elif isinstance(raw_args.get("_meta"), dict):
            meta_dict = raw_args["_meta"]

        raw_idemp = meta_dict.get("idempotency_key") or meta_dict.get("idempotencyKey")
        idemp_key = str(raw_idemp).strip() if raw_idemp is not None else None

        pinned_input_schema = self._tool_input_schemas.get(raw_name)
        if pinned_input_schema is not None:
            try:
                validate_json_schema(raw_args, pinned_input_schema)
            except SchemaValidationError as exc:
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "error": {
                        "code": -32602,
                        "message": f"tools/call arguments failed inputSchema validation: {exc}",
                    },
                }

        is_pinned = raw_name in self._pinned_tool_hashes
        adapter_req = AdapterRequest(
            adapter_id="first_party:mcp_stdio",
            adapter_version="1.0.0",
            source_protocol="mcp_stdio",
            adapter_trust="first_party_verified" if is_pinned else "untrusted_external",
            call_id=str(req_id) if req_id is not None else f"mcp:{raw_name}",
            session_id=self._session_id or self._boundary._session_id,
            agent_id=self._boundary._agent_id,
            tool=mapped.tool,
            verb=mapped.verb,
            resource=mapped.resource,
            params=raw_args,
            provenance=tuple(provenance),
            framework=self._boundary._framework,
            model=self._boundary._model,
            idempotency_key=idemp_key,
            schema_digest=self._pinned_tool_hashes.get(raw_name),
            caller_context=self._caller_context,
        )

        try:
            response = self._boundary.execute_request(
                adapter_req,
                input_schema=pinned_input_schema,
                caller_context=self._caller_context,
                fn=lambda _env, _dec: self._forward(msg),
                raise_on_postcondition_failure=True,
            )
            return dict(response) if isinstance(response, dict) else response
        except AdapterValidationError as exc:
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {
                    "code": -32602,
                    "message": f"Adapter validation failed ({exc.code}): {exc}",
                },
            }
        except ActionBlockedError as exc:
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "content": [{"type": "text", "text": f"Actentra blocked action: {exc}"}],
                    "isError": True,
                    "_meta": {"actentra_diagnostic": exc.to_diagnostic()},
                },
            }
        except PostconditionFailedError as exc:
            msg_text = f"Actentra postcondition verification {exc.outcome_status}: {exc}"
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "content": [{"type": "text", "text": msg_text}],
                    "isError": True,
                    "_meta": {
                        "actentra_diagnostic": exc.to_diagnostic(),
                        "actentra_outcome": exc.to_outcome_summary(),
                    },
                },
            }
        except Exception as exc:
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {
                    "code": -32603,
                    "message": f"Downstream MCP execution failed ({type(exc).__name__})",
                },
            }


def _read_bounded_line(stream: IO[str], max_bytes: int = _MAX_LINE_BYTES) -> str:
    """Read one line up to ``max_bytes`` UTF-8 bytes without unbounded buffering."""
    chunk = stream.readline(max_bytes + 1)
    if not chunk:
        return ""
    if len(chunk.encode("utf-8")) > max_bytes or (
        not chunk.endswith("\n") and len(chunk) >= max_bytes + 1
    ):
        raise MCPProxyError("JSON-RPC message exceeds 2 MiB limit")
    return chunk


def serve_stdio(
    *,
    boundary: Boundary,
    server_cmd: list[str],
    client_in: IO[str] | None = None,
    client_out: IO[str] | None = None,
    tool_mapper: ToolMapper | None = None,
    caller_context: CallerContext | None = None,
    session_id: str | None = None,
) -> int:
    """Spawn downstream MCP server (no shell=True) and proxy JSON-RPC lines."""
    if not server_cmd:
        raise MCPProxyError("server_cmd must be non-empty")

    in_stream = client_in or sys.stdin
    out_stream = client_out or sys.stdout

    proc = subprocess.Popen(  # noqa: S603
        server_cmd,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=sys.stderr,
        text=True,
        encoding="utf-8",
        bufsize=1,
    )
    assert proc.stdin is not None
    assert proc.stdout is not None

    def forward(msg: dict[str, Any]) -> dict[str, Any]:
        line = json.dumps(msg, ensure_ascii=False)
        if len(line.encode("utf-8")) > _MAX_LINE_BYTES:
            raise MCPProxyError("Outgoing JSON-RPC message exceeds 2 MiB limit")
        proc.stdin.write(line + "\n")  # type: ignore[union-attr]
        proc.stdin.flush()  # type: ignore[union-attr]
        if msg.get("id") is None:
            return {}
        resp_line = _read_bounded_line(proc.stdout, _MAX_LINE_BYTES)  # type: ignore[arg-type]
        if not resp_line:
            raise MCPProxyError("Downstream MCP server closed stdout unexpectedly")
        loaded = json.loads(resp_line)
        if not isinstance(loaded, dict):
            raise MCPProxyError("Downstream MCP response must be a JSON object")
        return loaded

    proxy = MCPStdioProxy(
        boundary=boundary,
        forward=forward,
        tool_mapper=tool_mapper,
        caller_context=caller_context,
        session_id=session_id,
    )
    try:
        while True:
            try:
                raw_line = _read_bounded_line(in_stream, _MAX_LINE_BYTES)
            except MCPProxyError:
                err_resp = {
                    "jsonrpc": "2.0",
                    "id": None,
                    "error": {"code": -32600, "message": "Request exceeds 2 MiB limit"},
                }
                out_stream.write(json.dumps(err_resp) + "\n")
                out_stream.flush()
                break
            if not raw_line:
                break
            stripped = raw_line.strip()
            if not stripped:
                continue
            try:
                msg = json.loads(stripped)
            except json.JSONDecodeError:
                err_resp = {
                    "jsonrpc": "2.0",
                    "id": None,
                    "error": {"code": -32700, "message": "Parse error"},
                }
                out_stream.write(json.dumps(err_resp) + "\n")
                out_stream.flush()
                continue
            if not isinstance(msg, dict):
                continue
            reply = proxy.handle_message(msg)
            if reply is not None:
                out_stream.write(json.dumps(reply, ensure_ascii=False) + "\n")
                out_stream.flush()
    finally:
        if proc.stdin is not None:
            proc.stdin.close()
        if proc.stdout is not None:
            proc.stdout.close()
        proc.terminate()
        try:
            proc.wait(timeout=3.0)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()
    return int(proc.returncode or 0)
