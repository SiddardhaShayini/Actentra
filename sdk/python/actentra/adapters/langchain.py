"""LangChain and LangGraph tool adapters for Actentra."""

from __future__ import annotations

from collections.abc import Callable, Sequence
from typing import Any

from actentra.adapters.function_calling import (
    _default_resource_extractor,
    _extract_callable_signature,
    _infer_verb_from_name,
)
from actentra.boundary import ActionBlockedError, Boundary, PostconditionFailedError
from actentra_core.adapters import AdapterRequest, AdapterValidationError
from actentra_core.canonicalize import canonicalize_json
from actentra_core.envelope import ProvenanceItem
from actentra_core.identity import CallerContext
from actentra_core.schema import validate_schema_definition

ResourceFn = Callable[[dict[str, Any]], str]


def _normalize_pydantic_schema(raw: dict[str, Any]) -> dict[str, Any]:
    """Normalize simple Pydantic JSON Schema constructs into Actentra's schema subset."""
    out: dict[str, Any] = {}
    for k, v in raw.items():
        if k in ("$defs", "definitions", "title"):
            continue
        if k == "anyOf" and isinstance(v, list):
            types = [item.get("type") for item in v if isinstance(item, dict) and "type" in item]
            if types and len(types) == len(v) and all(isinstance(t, str) for t in types):
                out["type"] = types
            continue
        if k == "properties" and isinstance(v, dict):
            out["properties"] = {
                str(pk): _normalize_pydantic_schema(pv) if isinstance(pv, dict) else pv
                for pk, pv in v.items()
            }
        elif k == "items" and isinstance(v, dict):
            out["items"] = _normalize_pydantic_schema(v)
        else:
            out[k] = v
    return out


def _extract_args_schema(tool: Any) -> dict[str, Any] | None:
    """Extract and validate JSON Schema from a LangChain tool's ``args_schema`` if present."""
    schema_obj = getattr(tool, "args_schema", None)
    if schema_obj is None:
        return None
    raw_schema: dict[str, Any] | None = None
    if isinstance(schema_obj, dict):
        raw_schema = dict(schema_obj)
    elif hasattr(schema_obj, "model_json_schema") and callable(schema_obj.model_json_schema):
        raw_schema = _normalize_pydantic_schema(dict(schema_obj.model_json_schema()))
    elif hasattr(schema_obj, "schema") and callable(schema_obj.schema):
        raw_schema = _normalize_pydantic_schema(dict(schema_obj.schema()))
    if raw_schema is None:
        return None
    validate_schema_definition(raw_schema)
    return raw_schema


class LangChainToolWrapper:
    """Wraps any LangChain BaseTool, structured tool, or callable with Actentra enforcement."""

    def __init__(
        self,
        tool: Any,
        boundary: Boundary,
        *,
        tool_name: str | None = None,
        verb: str | None = None,
        resource_fn: ResourceFn | None = None,
        provenance: list[ProvenanceItem] | tuple[ProvenanceItem, ...] = (),
        user_goal: str | None = None,
        caller_context: CallerContext | None = None,
        input_schema: dict[str, Any] | None = None,
        allow_underlying_access: bool = False,
    ) -> None:
        if input_schema is not None:
            validate_schema_definition(input_schema)
            resolved_schema: dict[str, Any] | None = input_schema
        else:
            resolved_schema = _extract_args_schema(tool)
        self._input_schema = resolved_schema
        self._underlying = tool
        self._allow_underlying_access = allow_underlying_access
        self._boundary = boundary
        fallback_name = getattr(tool, "__name__", "unnamed_tool")
        resolved_name = tool_name or getattr(tool, "name", fallback_name)
        self.name: str = str(resolved_name)
        desc = getattr(tool, "description", getattr(tool, "__doc__", "") or "")
        self.description: str = str(desc)
        self.verb: str = verb or _infer_verb_from_name(self.name)
        underlying_fn = (
            getattr(tool, "func", None)
            if callable(getattr(tool, "func", None))
            else getattr(tool, "_run", None)
            if callable(getattr(tool, "_run", None))
            else tool
            if callable(tool)
            else None
        )
        if underlying_fn is not None:
            callable_params, has_varkw = _extract_callable_signature(underlying_fn)
        else:
            callable_params, has_varkw = frozenset(), True
        self.resource_fn: ResourceFn = resource_fn or (
            lambda args: _default_resource_extractor(
                args,
                self.name,
                verb=self.verb,
                callable_params=callable_params,
                has_varkw=has_varkw,
            )
        )
        self._provenance = tuple(provenance)
        self._user_goal = user_goal
        self._caller_context = caller_context

    @property
    def underlying(self) -> Any:
        if not self._allow_underlying_access:
            raise PermissionError(
                "Direct access to .underlying is disabled; invoke through Actentra wrapper"
            )
        return self._underlying

    @property
    def input_schema(self) -> dict[str, Any] | None:
        return self._input_schema

    @property
    def boundary(self) -> Boundary:
        return self._boundary

    def _normalize_args(self, input_val: Any, kwargs: dict[str, Any]) -> dict[str, Any]:
        if isinstance(input_val, dict):
            merged = dict(input_val)
            merged.update(kwargs)
            return merged
        if input_val is not None:
            # Single argument passed (e.g. query string)
            merged = {"input": input_val}
            merged.update(kwargs)
            return merged
        return dict(kwargs)

    def _execute_underlying(self, input_val: Any, kwargs: dict[str, Any]) -> Any:
        actual_input = kwargs if input_val is None and kwargs else input_val
        # Check if underlying tool has an .invoke() method (standard modern LangChain)
        if hasattr(self._underlying, "invoke") and callable(self._underlying.invoke):
            config = kwargs.get("config") if isinstance(kwargs, dict) else None
            if config is not None:
                return self._underlying.invoke(actual_input, config=config)
            return self._underlying.invoke(actual_input)
        # Check if underlying tool has a .run() method (legacy LangChain)
        if hasattr(self._underlying, "run") and callable(self._underlying.run):
            if input_val is not None and kwargs:
                return self._underlying.run(input_val, **kwargs)
            if input_val is not None:
                return self._underlying.run(input_val)
            return self._underlying.run(**kwargs)
        # Direct callable fallback
        if callable(self._underlying):
            if isinstance(actual_input, dict) and not (input_val and kwargs):
                return self._underlying(**actual_input)
            if input_val is not None:
                return self._underlying(input_val, **kwargs)
            return self._underlying(**kwargs)
        raise TypeError(f"Underlying tool {self._underlying!r} is not callable")

    def invoke(
        self,
        input: Any = None,
        config: Any = None,
        *,
        caller_context: CallerContext | None = None,
        idempotency_key: str | None = None,
        call_id: str | None = None,
        provenance: list[ProvenanceItem] | tuple[ProvenanceItem, ...] | None = None,
        user_goal: str | None = None,
        **kwargs: Any,
    ) -> Any:
        """Mediate LangChain tool invoke() call through Actentra boundary."""
        args_dict = self._normalize_args(input, kwargs)
        resource = self.resource_fn(args_dict)

        exec_input = args_dict if isinstance(input, dict) else input
        extra_call_kwargs = {} if isinstance(input, dict) else dict(kwargs)
        if config is not None:
            extra_call_kwargs["config"] = config

        effective_ctx = caller_context or self._caller_context
        effective_prov = tuple(provenance) if provenance is not None else self._provenance
        effective_goal = user_goal if user_goal is not None else self._user_goal
        adapter_req = AdapterRequest(
            adapter_id="first_party:langchain",
            adapter_version="1.0.0",
            source_protocol="langchain",
            adapter_trust="first_party_verified",
            call_id=call_id or f"lc:{self.name}",
            session_id=self._boundary._session_id,
            agent_id=self._boundary._agent_id,
            tool=self.name,
            verb=self.verb,
            resource=resource,
            params=args_dict,
            provenance=effective_prov,
            user_goal=effective_goal,
            framework=self._boundary._framework,
            model=self._boundary._model,
            idempotency_key=idempotency_key,
            caller_context=effective_ctx,
        )
        return self._boundary.execute_request(
            adapter_req,
            input_schema=self._input_schema,
            fn=lambda _env, _dec: self._execute_underlying(exec_input, extra_call_kwargs),
            caller_context=effective_ctx,
            raise_on_postcondition_failure=True,
        )

    def run(self, *args: Any, **kwargs: Any) -> Any:
        """Mediate LangChain tool run() call through Actentra boundary."""
        first_arg = args[0] if args else None
        return self.invoke(first_arg, **kwargs)

    def __call__(self, *args: Any, **kwargs: Any) -> Any:
        first_arg = args[0] if args else None
        return self.invoke(first_arg, **kwargs)


def wrap_langchain_tool(
    tool: Any,
    boundary: Boundary,
    *,
    tool_name: str | None = None,
    verb: str | None = None,
    resource_fn: ResourceFn | None = None,
    provenance: list[ProvenanceItem] | tuple[ProvenanceItem, ...] = (),
    user_goal: str | None = None,
    caller_context: CallerContext | None = None,
    input_schema: dict[str, Any] | None = None,
    allow_underlying_access: bool = False,
) -> LangChainToolWrapper:
    """Convenience helper to wrap a LangChain tool with an Actentra Boundary."""
    return LangChainToolWrapper(
        tool=tool,
        boundary=boundary,
        tool_name=tool_name,
        verb=verb,
        resource_fn=resource_fn,
        provenance=provenance,
        user_goal=user_goal,
        caller_context=caller_context,
        input_schema=input_schema,
        allow_underlying_access=allow_underlying_access,
    )


class LangGraphToolAdapter:
    """LangGraph-compatible ToolNode dispatcher mediating tool_calls through Actentra."""

    def __init__(
        self,
        tools: Sequence[Any],
        boundary: Boundary,
        *,
        raise_on_blocked: bool = False,
        caller_context: CallerContext | None = None,
        allow_underlying_access: bool = False,
    ) -> None:
        self._boundary = boundary
        self._raise_on_blocked = raise_on_blocked
        self._caller_context = caller_context
        self._tools: dict[str, LangChainToolWrapper] = {}
        for item in tools:
            if isinstance(item, LangChainToolWrapper):
                wrapper = item
            else:
                wrapper = LangChainToolWrapper(
                    item,
                    boundary,
                    caller_context=caller_context,
                    allow_underlying_access=allow_underlying_access,
                )
            self._tools[wrapper.name] = wrapper

    @property
    def tools(self) -> dict[str, LangChainToolWrapper]:
        return dict(self._tools)

    def _error_message(
        self,
        *,
        call_id: str,
        name: str,
        error: str,
        outcome_status: str | None = None,
    ) -> dict[str, Any]:
        payload: dict[str, Any] = {"error": error}
        if outcome_status is not None:
            payload["outcome_status"] = outcome_status
        return {
            "role": "tool",
            "tool_call_id": call_id,
            "name": name,
            "content": canonicalize_json(payload),
            "status": "error",
        }

    def execute_tool_call(
        self,
        tool_call: Any,
        *,
        caller_context: CallerContext | None = None,
        provenance: list[ProvenanceItem] | tuple[ProvenanceItem, ...] | None = None,
        user_goal: str | None = None,
        idempotency_key: str | None = None,
    ) -> dict[str, Any]:
        """Execute a single LangGraph tool_call (dict or object) and return a ToolMessage dict."""
        if isinstance(tool_call, dict):
            raw_id = tool_call.get("id")
            raw_name = tool_call.get("name")
            has_args = "args" in tool_call
            raw_args = tool_call.get("args")
        else:
            raw_id = getattr(tool_call, "id", None)
            raw_name = getattr(tool_call, "name", None)
            has_args = hasattr(tool_call, "args")
            raw_args = getattr(tool_call, "args", None)

        call_id = str(raw_id).strip() if isinstance(raw_id, str) and raw_id.strip() else "lg_call"
        name_str = raw_name.strip() if isinstance(raw_name, str) and raw_name.strip() else ""
        if not name_str:
            err = "Missing or invalid tool name; expected non-empty string"
            if self._raise_on_blocked:
                raise ValueError(err)
            return self._error_message(call_id=call_id, name="unknown", error=err)

        if not has_args or not isinstance(raw_args, dict):
            err = f"Invalid or missing 'args' for tool '{name_str}'; expected dict"
            if self._raise_on_blocked:
                raise TypeError(err)
            return self._error_message(call_id=call_id, name=name_str, error=err)

        wrapper = self._tools.get(name_str)
        if wrapper is None:
            err = f"Tool '{name_str}' is not registered with Actentra LangGraphToolAdapter"
            if self._raise_on_blocked:
                raise KeyError(err)
            return self._error_message(call_id=call_id, name=name_str, error=err)

        effective_ctx = caller_context or self._caller_context
        try:
            result = wrapper.invoke(
                dict(raw_args),
                caller_context=effective_ctx,
                idempotency_key=idempotency_key,
                call_id=call_id,
                provenance=provenance,
                user_goal=user_goal,
            )
            content_str = (
                canonicalize_json(result) if isinstance(result, (dict, list)) else str(result)
            )
            return {
                "role": "tool",
                "tool_call_id": call_id,
                "name": name_str,
                "content": content_str,
                "status": "success",
            }
        except AdapterValidationError as exc:
            if self._raise_on_blocked:
                raise
            return self._error_message(
                call_id=call_id,
                name=name_str,
                error=f"Validation failed ({exc.code}): {exc}",
            )
        except ActionBlockedError as exc:
            if self._raise_on_blocked:
                raise
            return self._error_message(
                call_id=call_id,
                name=name_str,
                error=f"Blocked by Actentra policy: {exc}",
            )
        except PostconditionFailedError as exc:
            if self._raise_on_blocked:
                raise
            return self._error_message(
                call_id=call_id,
                name=name_str,
                error=f"Postcondition verification {exc.outcome_status}: {exc}",
                outcome_status=exc.outcome_status,
            )
        except Exception as exc:
            if self._raise_on_blocked:
                raise
            return self._error_message(
                call_id=call_id,
                name=name_str,
                error=f"Tool execution failed: {type(exc).__name__}",
            )

    def invoke(
        self,
        state_or_calls: dict[str, Any] | Sequence[Any],
        config: Any = None,
        *,
        caller_context: CallerContext | None = None,
        provenance: list[ProvenanceItem] | tuple[ProvenanceItem, ...] | None = None,
        user_goal: str | None = None,
    ) -> dict[str, list[dict[str, Any]]]:
        """LangGraph ToolNode-compatible invoke accepting ``{"messages": [...]}`` or tool_calls."""
        del config
        calls: Sequence[Any]
        if isinstance(state_or_calls, dict):
            messages = state_or_calls.get("messages")
            if not isinstance(messages, Sequence) or not messages:
                raise ValueError("LangGraph state must contain non-empty 'messages' sequence")
            last_msg = messages[-1]
            if isinstance(last_msg, dict):
                raw_calls = last_msg.get("tool_calls", [])
            else:
                raw_calls = getattr(last_msg, "tool_calls", [])
            if not isinstance(raw_calls, Sequence):
                raise ValueError("Last message 'tool_calls' must be a sequence")
            calls = raw_calls
        else:
            calls = state_or_calls

        outputs = [
            self.execute_tool_call(
                call,
                caller_context=caller_context,
                provenance=provenance,
                user_goal=user_goal,
            )
            for call in calls
        ]
        return {"messages": outputs}

    def __call__(
        self,
        state_or_calls: dict[str, Any] | Sequence[Any],
        config: Any = None,
        **kwargs: Any,
    ) -> dict[str, list[dict[str, Any]]]:
        return self.invoke(state_or_calls, config=config, **kwargs)


def wrap_langgraph_tools(
    tools: Sequence[Any],
    boundary: Boundary,
    *,
    raise_on_blocked: bool = False,
    caller_context: CallerContext | None = None,
    allow_underlying_access: bool = False,
) -> LangGraphToolAdapter:
    """Create a LangGraphToolAdapter wrapping all provided tools with Actentra enforcement."""
    return LangGraphToolAdapter(
        tools,
        boundary,
        raise_on_blocked=raise_on_blocked,
        caller_context=caller_context,
        allow_underlying_access=allow_underlying_access,
    )
