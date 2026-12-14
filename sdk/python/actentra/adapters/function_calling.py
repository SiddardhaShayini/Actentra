"""OpenAI/Anthropic-style function calling adapter for Actentra."""

from __future__ import annotations

import inspect
import json
import os
import re
import shlex
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

from actentra.boundary import ActionBlockedError, Boundary, PostconditionFailedError
from actentra_core.adapters import AdapterRequest, AdapterValidationError
from actentra_core.canonicalize import (
    CanonicalizationError,
    canonicalize_json,
    canonicalize_resource,
    canonicalize_windows_path,
)
from actentra_core.envelope import ProvenanceItem
from actentra_core.identity import CallerContext
from actentra_core.schema import validate_schema_definition
from actentra_executors.sqlite import _infer_verb as _infer_sql_verb
from actentra_executors.sqlite import _validate_single_statement as _validate_sql_single_statement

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
_EXEC_STRUCTURED_PROG_KEYS: tuple[str, ...] = ("executable", "program")
_EXEC_STRUCTURED_ARGV_KEYS: tuple[str, ...] = ("argv", "args")
_SHELL_FORBIDDEN_SUBSTRINGS: tuple[str, ...] = (
    "\x00",
    "\n",
    "\r",
    ";",
    "&",
    "|",
    ">",
    "<",
    "`",
    "$(",
    "${",
    "(",
    ")",
)
_INTERPRETER_EVAL_FLAGS: dict[str, frozenset[str]] = {
    "sh": frozenset({"-c"}),
    "bash": frozenset({"-c"}),
    "zsh": frozenset({"-c"}),
    "dash": frozenset({"-c"}),
    "ksh": frozenset({"-c"}),
    "ash": frozenset({"-c"}),
    "fish": frozenset({"-c"}),
    "cmd": frozenset({"/c", "/k"}),
    "cmd.exe": frozenset({"/c", "/k"}),
    "powershell": frozenset({"-c", "-command", "-encodedcommand", "-enc"}),
    "powershell.exe": frozenset({"-c", "-command", "-encodedcommand", "-enc"}),
    "pwsh": frozenset({"-c", "-command", "-encodedcommand", "-enc"}),
    "python": frozenset({"-c"}),
    "python3": frozenset({"-c"}),
    "node": frozenset({"-e", "--eval"}),
    "perl": frozenset({"-e", "-E"}),
    "ruby": frozenset({"-e"}),
}
_SQL_QUALIFIED_TABLE_RE = re.compile(
    r"\b(?:FROM|JOIN|INTO|UPDATE|TABLE)\s+"
    r"(?:[\"`\[]?([A-Za-z_][A-Za-z0-9_]*)[\"`\]]?)\s*\.\s*"
    r"(?:[\"`\[]?([A-Za-z_][A-Za-z0-9_]*)[\"`\]]?)",
    re.IGNORECASE,
)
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
    if verb.strip().lower() in ("write", "delete", "network", "exec"):
        return True
    return any(
        tok in norm
        for tok in ("file", "dir", "path", "http", "url", "sql", "shell", "cmd", "exec", "db")
    )


def _extract_callable_signature(fn: Callable[..., Any]) -> tuple[frozenset[str], bool]:
    """Return (explicit_param_names, has_varkw) for a Python callable."""
    try:
        sig = inspect.signature(fn)
    except (TypeError, ValueError):
        return frozenset(), True
    params = frozenset(
        name
        for name, p in sig.parameters.items()
        if p.kind
        not in (inspect.Parameter.VAR_POSITIONAL, inspect.Parameter.VAR_KEYWORD)
    )
    has_varkw = any(p.kind == inspect.Parameter.VAR_KEYWORD for p in sig.parameters.values())
    return params, has_varkw


def _validate_exec_tokens(tokens: list[str], tool_name: str) -> str:
    """Validate an executable + argument vector and return canonical ``exec:<prog>``."""
    if not tokens:
        raise ValueError(f"Empty command for execution tool {tool_name!r}")
    prog = tokens[0].strip()
    if not prog or any(bad in prog for bad in _SHELL_FORBIDDEN_SUBSTRINGS) or any(
        ch.isspace() for ch in prog
    ):
        raise ValueError(
            f"Unsafe executable token {prog!r} in execution tool {tool_name!r}"
        )
    prog_base = os.path.basename(prog).lower()
    prog_stem = prog_base[:-4] if prog_base.endswith(".exe") else prog_base
    prog_family = re.sub(r"\d+(?:\.\d+)*$", "", prog_stem)
    eval_flags = _INTERPRETER_EVAL_FLAGS.get(prog_base) or _INTERPRETER_EVAL_FLAGS.get(
        prog_family
    )
    if eval_flags is not None:
        for arg in tokens[1:]:
            arg_low = arg.strip().lower()
            if arg_low in eval_flags:
                raise ValueError(
                    f"Inline interpreter command flag {arg!r} for {prog_base!r} is not "
                    f"permitted without explicit custom resource_fn/tool_mapper"
                )
            # Combined short flags such as -ic, -lc, -ec when -c or -e is disallowed
            if (
                arg_low.startswith("-")
                and not arg_low.startswith("--")
                and len(arg_low) > 2
                and any(f"-{ch}" in eval_flags for ch in arg_low[1:])
            ):
                raise ValueError(
                    f"Inline interpreter combined flag {arg!r} for {prog_base!r} is not "
                    f"permitted without explicit custom resource_fn/tool_mapper"
                )
    for arg in tokens[1:]:
        if "\x00" in arg:
            raise ValueError(f"NUL byte in command argument for tool {tool_name!r}")
    return f"exec:{prog}"


def _validate_and_resolve_exec(args: dict[str, Any], tool_name: str) -> list[tuple[str, str]]:
    """Validate structured or string command execution arguments and reject shell metachars."""
    candidates: list[tuple[str, str]] = []

    prog_val: str | None = None
    prog_key: str | None = None
    for key in _EXEC_STRUCTURED_PROG_KEYS:
        raw = args.get(key)
        if isinstance(raw, str) and raw.strip():
            prog_val = raw.strip()
            prog_key = key
            break

    argv_val: list[str] | None = None
    for key in _EXEC_STRUCTURED_ARGV_KEYS:
        raw_argv = args.get(key)
        if isinstance(raw_argv, (list, tuple)):
            if not all(isinstance(x, str) for x in raw_argv):
                raise ValueError(
                    f"Execution argument vector '{key}' for {tool_name!r} must contain strings"
                )
            argv_val = list(raw_argv)
            break

    if prog_val is not None:
        if argv_val and argv_val[0] != prog_val:
            raise ValueError(
                f"Conflicting executable {prog_val!r} and argv[0]={argv_val[0]!r} for {tool_name!r}"
            )
        rest_args = argv_val[1:] if argv_val and argv_val[0] == prog_val else (argv_val or [])
        tokens = [prog_val, *rest_args]
        candidates.append((prog_key or "executable", _validate_exec_tokens(tokens, tool_name)))
    elif argv_val is not None:
        if not argv_val:
            raise ValueError(f"Empty argument vector for execution tool {tool_name!r}")
        candidates.append(("argv", _validate_exec_tokens(argv_val, tool_name)))

    for key in _EXEC_ARG_KEYS:
        val = args.get(key)
        if isinstance(val, str) and val.strip():
            raw_cmd = val.strip()
            for bad in _SHELL_FORBIDDEN_SUBSTRINGS:
                if bad in raw_cmd:
                    raise ValueError(
                        f"Unsupported shell syntax ({bad!r}) in '{key}' for tool {tool_name!r}: "
                        "compound commands, chaining, pipelines, redirections, and substitutions "
                        "are prohibited"
                    )
            try:
                tokens = shlex.split(raw_cmd, posix=True)
            except ValueError as exc:
                raise ValueError(
                    f"Malformed shell command syntax in '{key}' for tool {tool_name!r}: {exc}"
                ) from exc
            candidates.append((key, _validate_exec_tokens(tokens, tool_name)))

    return candidates


def _validate_and_resolve_sql(
    args: dict[str, Any],
    tool_name: str,
    *,
    sql_database_default: str = "sqlite:///default.db",
) -> list[tuple[str, str]]:
    """Validate SQL query arguments against multi-statement, ATTACH/DETACH, and cross-DB refs."""
    candidates: list[tuple[str, str]] = []
    queries: list[tuple[str, str]] = []
    for key in _SQL_ARG_KEYS:
        raw_q = args.get(key)
        if isinstance(raw_q, str) and raw_q.strip():
            queries.append((key, raw_q.strip()))

    for q_key, raw_q in queries:
        try:
            clean_sql = _validate_sql_single_statement(raw_q)
        except Exception as exc:
            raise ValueError(
                f"Unsafe SQL in '{q_key}' for tool {tool_name!r}: {exc}"
            ) from exc

        for match in _SQL_QUALIFIED_TABLE_RE.finditer(clean_sql):
            schema_name = match.group(1).lower()
            if schema_name != "main":
                raise ValueError(
                    f"SQL query in '{q_key}' accesses non-main/attached database schema "
                    f"{match.group(1)!r}, which is not permitted"
                )
        # Validate verb classification succeeds (CTE-aware)
        _infer_sql_verb(clean_sql)

    raw_db = args.get("database")
    if isinstance(raw_db, str) and raw_db.strip():
        candidates.append(("database", raw_db.strip()))
    elif queries:
        candidates.append((queries[0][0], sql_database_default))

    return candidates


def _is_absolute_fs_path(raw_path: str) -> bool:
    s = raw_path.strip()
    if s.startswith("/"):
        return True
    return len(s) >= 3 and s[0].isascii() and s[0].isalpha() and s[1] == ":" and s[2] in ("/", "\\")


def _resolve_path_candidate(raw_val: str) -> str:
    """Resolve a path argument to its real filesystem identity when absolute."""
    tail = raw_val[5:].strip() if raw_val.lower().startswith("path:") else raw_val.strip()
    if _is_absolute_fs_path(tail) or tail.startswith(("\\\\", "//")):
        try:
            canon = canonicalize_windows_path(tail, resolve_fs=True)
            return f"path:{canon}"
        except CanonicalizationError as exc:
            raise ValueError(f"Invalid or unsafe filesystem path {raw_val!r}: {exc}") from exc
    return f"path:{tail}"


def _normalize_resource_for_comparison(resource: str) -> str:
    """Normalize a resource string for conflict comparison, resolving real fs paths."""
    clean = resource.strip()
    if clean.lower().startswith("path:"):
        tail = clean[5:].strip()
        if _is_absolute_fs_path(tail) or tail.startswith(("\\\\", "//")):
            return f"path:{canonicalize_windows_path(tail, resolve_fs=True)}"
        try:
            return canonicalize_resource(clean)
        except CanonicalizationError:
            norm_tail = tail.replace("\\", "/")
            return f"path:{norm_tail.lower() if os.name == 'nt' else norm_tail}"
    if clean.lower().startswith(("http://", "https://")):
        return clean.rstrip("/").lower()
    return clean


def resolve_tool_resource(
    args: dict[str, Any],
    fallback_tool: str,
    *,
    verb: str = "other",
    prefix: str = "tool",
    sql_database_default: str = "sqlite:///default.db",
    callable_params: frozenset[str] | None = None,
    has_varkw: bool = True,
    allow_explicit_resource: bool = False,
) -> str:
    """Authoritatively resolve a tool's target resource and fail closed on conflicts or gaps.

    Security Contract:
    1. Collects all present execution-target arguments (path, URL, SQL, exec/argv).
    2. Resolves absolute filesystem paths through ``resolve_fs=True`` (symlink/junction realpath).
    3. Validates shell commands strictly (rejecting chaining, pipes, redirections, substitutions).
    4. Validates SQL queries against multi-statement, ATTACH/DETACH, PRAGMA, and non-main schemas.
    5. Rejects any conflict between target arguments or between ``resource`` and target arguments.
    6. Explicit ``resource`` metadata is NEVER accepted as a substitute for a missing target on
       sensitive operations unless the callable explicitly declares ``resource`` without
       ``**kwargs`` (or ``allow_explicit_resource=True`` is configured by the integrator).
    """
    raw_explicit = args.get("resource")
    explicit_resource = (
        raw_explicit.strip() if isinstance(raw_explicit, str) and raw_explicit.strip() else None
    )

    target_candidates: list[tuple[str, str]] = []

    for key in _PATH_ARG_KEYS:
        val = args.get(key)
        if isinstance(val, str) and val.strip():
            target_candidates.append((key, _resolve_path_candidate(val.strip())))

    for key in _URL_ARG_KEYS:
        val = args.get(key)
        if isinstance(val, str) and val.strip():
            target_candidates.append((key, val.strip()))

    target_candidates.extend(
        _validate_and_resolve_sql(args, fallback_tool, sql_database_default=sql_database_default)
    )
    target_candidates.extend(_validate_and_resolve_exec(args, fallback_tool))

    if target_candidates:
        first_key, first_res = target_candidates[0]
        first_norm = _normalize_resource_for_comparison(first_res)
        for other_key, other_res in target_candidates[1:]:
            other_norm = _normalize_resource_for_comparison(other_res)
            if other_norm != first_norm:
                raise ValueError(
                    f"Conflicting target resource arguments for tool {fallback_tool!r}: "
                    f"{first_key}={first_res!r} conflicts with {other_key}={other_res!r}"
                )

        if explicit_resource is not None:
            explicit_norm = _normalize_resource_for_comparison(explicit_resource)
            if explicit_norm != first_norm:
                raise ValueError(
                    f"Conflicting resource metadata for tool {fallback_tool!r}: "
                    f"resource={explicit_resource!r} does not match execution target "
                    f"{first_key}={first_res!r}"
                )

        return first_res

    is_sensitive = _is_resource_sensitive_tool(fallback_tool, verb)

    if explicit_resource is not None:
        # Explicit `resource` is accepted as the actual target ONLY when the tool signature
        # proves the callable consumes `resource` without `**kwargs` (or integrator opted in).
        callable_consumes_resource = allow_explicit_resource or (
            callable_params is not None and "resource" in callable_params and not has_varkw
        )
        if callable_consumes_resource:
            if explicit_resource.lower().startswith("path:"):
                return _resolve_path_candidate(explicit_resource)
            return explicit_resource
        raise ValueError(
            f"Explicit 'resource' metadata cannot substitute for an unknown or undeclared "
            f"execution target on tool {fallback_tool!r}; supply a recognized target argument "
            f"or configure an explicit custom resource_fn/tool_mapper"
        )

    if is_sensitive:
        raise ValueError(
            f"Cannot determine target resource for security-sensitive tool {fallback_tool!r} "
            f"(verb={verb!r}); supply a recognized resource argument or configure resource_fn"
        )
    return f"{prefix}:{fallback_tool}"


def _default_resource_extractor(
    args: dict[str, Any],
    fallback_tool: str,
    *,
    verb: str = "other",
    prefix: str = "tool",
    callable_params: frozenset[str] | None = None,
    has_varkw: bool = True,
    allow_explicit_resource: bool = False,
) -> str:
    """Extract a canonical resource identifier from well-known tool argument keys."""
    return resolve_tool_resource(
        args,
        fallback_tool,
        verb=verb,
        prefix=prefix,
        callable_params=callable_params,
        has_varkw=has_varkw,
        allow_explicit_resource=allow_explicit_resource,
    )


@dataclass(frozen=True, slots=True)
class ProtectedTool:
    name: str
    fn: Callable[..., Any]
    verb: str
    resource_fn: ResourceFn
    description: str = ""
    input_schema: dict[str, Any] | None = None


def _strict_json_loads_no_duplicates(raw_text: str) -> Any:
    def _reject_dup_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        out: dict[str, Any] = {}
        for k, v in pairs:
            if k in out:
                raise ValueError(f"Duplicate JSON key: {k!r}")
            out[k] = v
        return out

    def _reject_non_finite(val: str) -> Any:
        raise ValueError(f"Non-finite JSON constant {val!r} is not permitted")

    return json.loads(
        raw_text,
        object_pairs_hook=_reject_dup_keys,
        parse_constant=_reject_non_finite,
    )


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
        input_schema: dict[str, Any] | None = None,
    ) -> None:
        """Register a Python callable under a tool name."""
        clean_name = name.strip()
        if input_schema is not None:
            validate_schema_definition(input_schema)
        inferred_verb = verb or _infer_verb_from_name(clean_name)
        callable_params, has_varkw = _extract_callable_signature(fn)
        res_fn = resource_fn or (
            lambda args: _default_resource_extractor(
                args,
                clean_name,
                verb=inferred_verb,
                callable_params=callable_params,
                has_varkw=has_varkw,
            )
        )

        self._tools[clean_name] = ProtectedTool(
            name=clean_name,
            fn=fn,
            verb=inferred_verb,
            resource_fn=res_fn,
            description=description,
            input_schema=input_schema,
        )

    def execute_call(
        self,
        tool_call: Any,
        *,
        provenance: list[ProvenanceItem] | tuple[ProvenanceItem, ...] = (),
        user_goal: str | None = None,
        caller_context: CallerContext | None = None,
        idempotency_key: str | None = None,
    ) -> dict[str, Any]:
        """Execute a tool call dict or OpenAI SDK tool-call object.

        Supports standard OpenAI dicts, direct ``{"name", "arguments"}`` dicts,
        and duck-typed OpenAI SDK objects (``ChatCompletionMessageToolCall`` and
        ``ResponseFunctionToolCall``).
        """
        if not isinstance(tool_call, dict):
            if hasattr(tool_call, "function") and getattr(tool_call, "function", None) is not None:
                fn_obj = tool_call.function
                tool_call = {
                    "id": getattr(tool_call, "id", None),
                    "type": getattr(tool_call, "type", "function"),
                    "function": {
                        "name": getattr(fn_obj, "name", None),
                        "arguments": getattr(fn_obj, "arguments", None),
                    },
                }
            elif hasattr(tool_call, "name") and hasattr(tool_call, "arguments"):
                tool_call = {
                    "id": getattr(tool_call, "call_id", None) or getattr(tool_call, "id", None),
                    "name": getattr(tool_call, "name", None),
                    "arguments": getattr(tool_call, "arguments", None),
                }
            else:
                err_msg = (
                    f"Invalid tool_call payload type {type(tool_call).__name__}; expected dict"
                )
                if self._raise_on_blocked:
                    raise TypeError(err_msg)
                return self._error_response("call_default", err_msg)

        call_id = str(tool_call.get("id") or "call_default")

        # Resolve name & arguments from either OpenAI or direct format (strictly, no coercion)
        if "function" in tool_call:
            fn_part = tool_call.get("function")
            if not isinstance(fn_part, dict):
                err_msg = "Invalid 'function' field in tool_call; expected object"
                if self._raise_on_blocked:
                    raise ValueError(err_msg)
                return self._error_response(call_id, err_msg)
            raw_name_val = fn_part.get("name")
            has_args = "arguments" in fn_part
            raw_args = fn_part.get("arguments")
        else:
            raw_name_val = tool_call.get("name")
            has_args = "arguments" in tool_call
            raw_args = tool_call.get("arguments")

        if not isinstance(raw_name_val, str) or not raw_name_val.strip():
            err_msg = "Missing or invalid tool name; expected non-empty string"
            if self._raise_on_blocked:
                raise ValueError(err_msg)
            return self._error_response(call_id, err_msg)
        raw_name = raw_name_val

        if not has_args:
            err_msg = f"Missing 'arguments' for tool '{raw_name}'"
            if self._raise_on_blocked:
                raise ValueError(err_msg)
            return self._error_response(call_id, err_msg)

        if isinstance(raw_args, str):
            if not raw_args.strip():
                err_msg = "Invalid tool arguments: empty string is not a JSON object"
                if self._raise_on_blocked:
                    raise ValueError(err_msg)
                return self._error_response(call_id, err_msg)
            try:
                decoded_args = _strict_json_loads_no_duplicates(raw_args)
            except (json.JSONDecodeError, ValueError) as exc:
                if self._raise_on_blocked:
                    raise ValueError(f"Invalid JSON in tool arguments: {exc}") from exc
                return self._error_response(call_id, f"Invalid JSON in tool arguments: {exc}")
            if not isinstance(decoded_args, dict):
                err_msg = (
                    f"Invalid tool arguments: JSON must decode to an object, "
                    f"got {type(decoded_args).__name__}"
                )
                if self._raise_on_blocked:
                    raise ValueError(err_msg)
                return self._error_response(call_id, err_msg)
            args = decoded_args
        elif isinstance(raw_args, dict):
            args = dict(raw_args)
        else:
            err_msg = (
                f"Invalid tool arguments type {type(raw_args).__name__}; expected JSON object"
            )
            if self._raise_on_blocked:
                raise TypeError(err_msg)
            return self._error_response(call_id, err_msg)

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
        adapter_req = AdapterRequest(
            adapter_id="first_party:openai_function_calling",
            adapter_version="1.0.0",
            source_protocol="openai_function_calling",
            adapter_trust="first_party_verified",
            call_id=call_id,
            session_id=self._boundary._session_id,
            agent_id=self._boundary._agent_id,
            tool=tool_obj.name,
            verb=tool_obj.verb,
            resource=resource,
            params=args,
            provenance=tuple(provenance),
            user_goal=user_goal,
            framework=self._boundary._framework,
            model=self._boundary._model,
            idempotency_key=idempotency_key,
            caller_context=effective_ctx,
        )
        try:
            result = self._boundary.execute_request(
                adapter_req,
                input_schema=tool_obj.input_schema,
                fn=lambda _env, _dec: self._invoke_callable(tool_obj.fn, args),
                caller_context=effective_ctx,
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
        except AdapterValidationError as exc:
            if self._raise_on_blocked:
                raise
            return self._error_response(call_id, f"Validation failed ({exc.code}): {exc}")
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

    def execute_tool_calls(
        self,
        response_or_calls: Any,
        *,
        provenance: list[ProvenanceItem] | tuple[ProvenanceItem, ...] = (),
        user_goal: str | None = None,
        caller_context: CallerContext | None = None,
        idempotency_key: str | None = None,
    ) -> list[dict[str, Any]]:
        """Execute tool calls from an OpenAI ChatCompletion, Message, Response, or list."""
        calls: list[Any]
        if isinstance(response_or_calls, (list, tuple)):
            calls = list(response_or_calls)
        elif hasattr(response_or_calls, "choices") and response_or_calls.choices:
            msg = response_or_calls.choices[0].message
            calls = list(getattr(msg, "tool_calls", None) or ())
        elif hasattr(response_or_calls, "tool_calls"):
            calls = list(getattr(response_or_calls, "tool_calls", None) or ())
        elif hasattr(response_or_calls, "output"):
            calls = [
                item
                for item in (getattr(response_or_calls, "output", None) or ())
                if (isinstance(item, dict) and item.get("type") == "function_call")
                or getattr(item, "type", None) == "function_call"
            ]
        else:
            raise TypeError(
                f"Expected OpenAI response/message or sequence of tool calls, "
                f"got {type(response_or_calls).__name__}"
            )
        return [
            self.execute_call(
                call,
                provenance=provenance,
                user_goal=user_goal,
                caller_context=caller_context,
                idempotency_key=idempotency_key,
            )
            for call in calls
        ]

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
