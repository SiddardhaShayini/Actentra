"""OpenAI/Anthropic-style function calling adapter for Actentra."""

from __future__ import annotations

import inspect
import json
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

from actentra.boundary import ActionBlockedError, Boundary, PostconditionFailedError
from actentra_core.canonicalize import canonicalize_json
from actentra_core.envelope import ProvenanceItem
from actentra_core.identity import CallerContext

ResourceFn = Callable[[dict[str, Any]], str]


def _infer_verb_from_name(name: str) -> str:
    n = name.lower()
    if n.startswith(("read", "get", "list", "fetch", "search", "view", "describe")):
        return "read"
    if n.startswith(("delete", "remove", "drop", "destroy", "purge")):
        return "delete"
    if n.startswith(("write", "edit", "create", "update", "set", "save", "insert", "append")):
        return "write"
    if n.startswith(("exec", "run", "bash", "sh", "cmd", "powershell")):
        return "exec"
    if n.startswith(("http", "curl", "post", "webhook", "email")):
        return "network"
    return "other"


_PATH_ARG_KEYS: tuple[str, ...] = (
    "path",
    "file_path",
    "target_path",
    "filepath",
    "target_file",
    "filename",
    "file",
    "directory",
    "dir",
    "dest",
    "destination",
)
_URL_ARG_KEYS: tuple[str, ...] = ("url", "uri", "endpoint", "target_url")
_SQL_ARG_KEYS: tuple[str, ...] = ("query", "sql")
_EXEC_ARG_KEYS: tuple[str, ...] = ("command", "cmd")
_RESOURCE_SENSITIVE_TOOLS: frozenset[str] = frozenset(
    {
        "read_file",
        "list_dir",
        "list_directory",
        "write_file",
        "edit_file",
        "delete_file",
        "remove_file",
        "http_request",
        "http_get",
        "http_post",
        "fetch",
        "sql_query",
        "sql_execute",
        "execute_command",
        "run_command",
    }
)


def _is_resource_sensitive_tool(tool_name: str, verb: str) -> bool:
    """Return True if falling back to tool:<name> would risk bypassing resource policies."""
    norm = tool_name.strip().lower()
    if norm.startswith(("fs.", "http.", "net.http", "webhook.", "sql.", "shell.")):
        return True
    if norm in _RESOURCE_SENSITIVE_TOOLS:
        return True
    if verb.strip().lower() in ("delete", "network", "exec"):
        return True
    return any(
        tok in norm for tok in ("file", "dir", "path", "http", "url", "sql", "shell", "cmd", "exec")
    )


def _default_resource_extractor(
    args: dict[str, Any],
    fallback_tool: str,
    *,
    verb: str = "other",
    prefix: str = "tool",
) -> str:
    """Extract a canonical resource identifier from well-known tool argument keys."""
    res_val = args.get("resource")
    if isinstance(res_val, str) and res_val.strip():
        return res_val.strip()

    for key in _PATH_ARG_KEYS:
        val = args.get(key)
        if isinstance(val, str) and val.strip():
            return val if val.startswith("path:") else f"path:{val}"

    for key in _URL_ARG_KEYS:
        val = args.get(key)
        if isinstance(val, str) and val.strip():
            return val.strip()

    for key in _SQL_ARG_KEYS:
        val = args.get(key)
        if isinstance(val, str) and val.strip():
            return str(args.get("database", "sqlite:///default.db"))

    for key in _EXEC_ARG_KEYS:
        val = args.get(key)
        if isinstance(val, str) and val.strip():
            cmd_head = val.strip().split()[0]
            return f"exec:{cmd_head}"

    if _is_resource_sensitive_tool(fallback_tool, verb):
        raise ValueError(
            f"Cannot determine target resource for security-sensitive tool {fallback_tool!r} "
            f"(verb={verb!r}); supply a recognized resource argument or configure resource_fn"
        )
    return f"{prefix}:{fallback_tool}"


@dataclass(frozen=True, slots=True)
class ProtectedTool:
    name: str
    fn: Callable[..., Any]
    verb: str
    resource_fn: ResourceFn
    description: str = ""


class FunctionCallAdapter:
    """Intermediary mediating agent tool calls (e.g. OpenAI function-calling format)."""

    def __init__(
        self,
        boundary: Boundary,
        *,
        raise_on_blocked: bool = False,
        caller_context: CallerContext | None = None,
    ) -> None:
        self._boundary = boundary
        self._raise_on_blocked = raise_on_blocked
        self._caller_context = caller_context
        self._tools: dict[str, ProtectedTool] = {}

    @property
    def boundary(self) -> Boundary:
        return self._boundary

    def register_tool(
        self,
        name: str,
        fn: Callable[..., Any],
        *,
        verb: str | None = None,
        resource_fn: ResourceFn | None = None,
        description: str = "",
    ) -> None:
        """Register a Python callable under a tool name."""
        clean_name = name.strip()
        inferred_verb = verb or _infer_verb_from_name(clean_name)
        res_fn = resource_fn or (
            lambda args: _default_resource_extractor(args, clean_name, verb=inferred_verb)
        )

        self._tools[clean_name] = ProtectedTool(
            name=clean_name,
            fn=fn,
            verb=inferred_verb,
            resource_fn=res_fn,
            description=description,
        )

    def execute_call(
        self,
        tool_call: dict[str, Any],
        *,
        provenance: list[ProvenanceItem] | tuple[ProvenanceItem, ...] = (),
        user_goal: str | None = None,
        caller_context: CallerContext | None = None,
        idempotency_key: str | None = None,
    ) -> dict[str, Any]:
        """Execute a tool call dict and return an OpenAI-compatible tool response message.

        Supports both standard OpenAI format:
            {"id": "call_1", "type": "function", "function": {"name": "..", "arguments": "{}"}}
        and direct format:
            {"name": "...", "arguments": {...}}
        """
        call_id = str(tool_call.get("id") or "call_default")

        # Resolve name & arguments from either format
        fn_part = tool_call.get("function")
        if isinstance(fn_part, dict):
            raw_name = str(fn_part.get("name", ""))
            raw_args = fn_part.get("arguments", {})
        else:
            raw_name = str(tool_call.get("name", ""))
            raw_args = tool_call.get("arguments", {})

        if isinstance(raw_args, str):
            try:
                args = json.loads(raw_args) if raw_args.strip() else {}
            except json.JSONDecodeError as exc:
                return self._error_response(call_id, f"Invalid JSON in tool arguments: {exc}")
        elif isinstance(raw_args, dict):
            args = dict(raw_args)
        else:
            args = {}

        tool_obj = self._tools.get(raw_name)
        if tool_obj is None:
            err_msg = f"Tool '{raw_name}' is not registered with Actentra FunctionCallAdapter"
            if self._raise_on_blocked:
                raise KeyError(err_msg)
            return self._error_response(call_id, err_msg)

        try:
            resource = tool_obj.resource_fn(args)
        except Exception as exc:
            err_msg = f"Failed to compute resource identifier for '{raw_name}': {exc}"
            if self._raise_on_blocked:
                raise
            return self._error_response(call_id, err_msg)

        effective_ctx = caller_context or self._caller_context
        try:
            result = self._boundary.execute(
                tool=tool_obj.name,
                verb=tool_obj.verb,
                resource=resource,
                params=args,
                fn=lambda _env, _dec: self._invoke_callable(tool_obj.fn, args),
                provenance=provenance,
                user_goal=user_goal,
                caller_context=effective_ctx,
                idempotency_key=idempotency_key,
                raise_on_postcondition_failure=True,
            )
            content_str = (
                canonicalize_json(result) if isinstance(result, (dict, list)) else str(result)
            )
            return {
                "role": "tool",
                "tool_call_id": call_id,
                "content": content_str,
                "is_error": False,
            }
        except ActionBlockedError as exc:
            if self._raise_on_blocked:
                raise
            return self._error_response(call_id, f"Blocked by Actentra policy: {exc}")
        except PostconditionFailedError as exc:
            if self._raise_on_blocked:
                raise
            return self._error_response(
                call_id,
                f"Postcondition verification {exc.outcome_status}: {exc}",
                details=exc.to_outcome_summary(),
            )
        except Exception as exc:
            if self._raise_on_blocked:
                raise
            return self._error_response(call_id, f"Tool execution failed: {type(exc).__name__}")

    def _invoke_callable(self, fn: Callable[..., Any], args: dict[str, Any]) -> Any:
        sig = inspect.signature(fn)
        # Check if function takes **kwargs
        has_varkw = any(p.kind == inspect.Parameter.VAR_KEYWORD for p in sig.parameters.values())
        if has_varkw:
            return fn(**args)
        # Filter to declared params only
        filtered = {k: v for k, v in args.items() if k in sig.parameters}
        return fn(**filtered)

    def _error_response(
        self,
        call_id: str,
        error_message: str,
        *,
        details: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        payload: dict[str, Any] = {"error": error_message}
        if details:
            payload.update(details)
        return {
            "role": "tool",
            "tool_call_id": call_id,
            "content": json.dumps(payload),
            "is_error": True,
        }
