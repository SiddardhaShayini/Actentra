"""LlamaIndex tool adapter for Actentra."""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

from actentra.adapters.function_calling import (
    _default_resource_extractor,
    _extract_callable_signature,
    _infer_verb_from_name,
)
from actentra.adapters.langchain import _normalize_pydantic_schema
from actentra.boundary import Boundary
from actentra_core.adapters import AdapterRequest
from actentra_core.envelope import ProvenanceItem
from actentra_core.identity import CallerContext
from actentra_core.schema import validate_schema_definition

ResourceFn = Callable[[dict[str, Any]], str]


def _extract_llamaindex_schema(tool: Any) -> dict[str, Any] | None:
    """Extract and validate JSON Schema from a LlamaIndex tool's ``metadata.fn_schema``."""
    metadata = getattr(tool, "metadata", None)
    schema_obj = getattr(metadata, "fn_schema", None) if metadata is not None else None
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


class LlamaIndexToolWrapper:
    """Wraps a LlamaIndex ``FunctionTool`` / ``BaseTool`` with Actentra enforcement."""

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
            resolved_schema = _extract_llamaindex_schema(tool)
        self._input_schema = resolved_schema
        self._underlying = tool
        self._allow_underlying_access = allow_underlying_access
        self._boundary = boundary

        metadata = getattr(tool, "metadata", None)
        meta_name = getattr(metadata, "name", None) if metadata is not None else None
        meta_desc = getattr(metadata, "description", "") if metadata is not None else ""
        fallback_name = getattr(tool, "__name__", "unnamed_tool")
        self.name: str = str(tool_name or meta_name or getattr(tool, "name", fallback_name))
        self.description: str = str(meta_desc or getattr(tool, "description", "") or "")
        self.verb: str = verb or _infer_verb_from_name(self.name)

        underlying_fn = (
            getattr(tool, "fn", None)
            if callable(getattr(tool, "fn", None))
            else getattr(tool, "_fn", None)
            if callable(getattr(tool, "_fn", None))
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

    @property
    def metadata(self) -> Any:
        return getattr(self._underlying, "metadata", None)

    def _normalize_args(self, args: tuple[Any, ...], kwargs: dict[str, Any]) -> dict[str, Any]:
        if len(args) == 1 and isinstance(args[0], dict) and not kwargs:
            return dict(args[0])
        merged: dict[str, Any] = {}
        if args:
            if len(args) == 1 and isinstance(args[0], dict):
                merged.update(args[0])
            elif len(args) == 1:
                merged["input"] = args[0]
            else:
                merged["args"] = list(args)
        merged.update(kwargs)
        return merged

    def _execute_underlying(self, args: tuple[Any, ...], kwargs: dict[str, Any]) -> Any:
        if hasattr(self._underlying, "call") and callable(self._underlying.call):
            return self._underlying.call(*args, **kwargs)
        if callable(self._underlying):
            return self._underlying(*args, **kwargs)
        raise TypeError(f"Underlying LlamaIndex tool {self._underlying!r} is not callable")

    def call(
        self,
        *args: Any,
        caller_context: CallerContext | None = None,
        idempotency_key: str | None = None,
        call_id: str | None = None,
        **kwargs: Any,
    ) -> Any:
        """Mediate LlamaIndex tool ``call()`` through Actentra boundary."""
        args_dict = self._normalize_args(args, kwargs)
        if len(args) == 1 and isinstance(args[0], dict) and kwargs:
            exec_args: tuple[Any, ...] = (args_dict,)
            exec_kwargs: dict[str, Any] = {}
        else:
            exec_args = args
            exec_kwargs = kwargs
        resource = self.resource_fn(args_dict)
        effective_ctx = caller_context or self._caller_context
        adapter_req = AdapterRequest(
            adapter_id="first_party:llamaindex",
            adapter_version="1.0.0",
            source_protocol="llamaindex",
            adapter_trust="first_party_verified",
            call_id=call_id or f"li:{self.name}",
            session_id=self._boundary._session_id,
            agent_id=self._boundary._agent_id,
            tool=self.name,
            verb=self.verb,
            resource=resource,
            params=args_dict,
            provenance=self._provenance,
            user_goal=self._user_goal,
            framework=self._boundary._framework,
            model=self._boundary._model,
            idempotency_key=idempotency_key,
            caller_context=effective_ctx,
        )
        return self._boundary.execute_request(
            adapter_req,
            input_schema=self._input_schema,
            fn=lambda _env, _dec: self._execute_underlying(exec_args, exec_kwargs),
            caller_context=effective_ctx,
            raise_on_postcondition_failure=True,
        )

    def __call__(self, *args: Any, **kwargs: Any) -> Any:
        return self.call(*args, **kwargs)


def wrap_llamaindex_tool(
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
) -> LlamaIndexToolWrapper:
    """Convenience helper to wrap a LlamaIndex tool with an Actentra Boundary."""
    return LlamaIndexToolWrapper(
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
