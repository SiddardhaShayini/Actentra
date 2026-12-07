"""LangChain tool adapter for Actentra."""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

from actentra.adapters.function_calling import (
    _default_resource_extractor,
    _extract_callable_signature,
    _infer_verb_from_name,
)
from actentra.boundary import Boundary
from actentra_core.adapters import AdapterRequest
from actentra_core.envelope import ProvenanceItem
from actentra_core.identity import CallerContext
from actentra_core.schema import validate_schema_definition

ResourceFn = Callable[[dict[str, Any]], str]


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
    ) -> None:
        if input_schema is not None:
            validate_schema_definition(input_schema)
        self._input_schema = input_schema
        self._underlying = tool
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
        return self._underlying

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
        **kwargs: Any,
    ) -> Any:
        """Mediate LangChain tool invoke() call through Actentra boundary."""
        args_dict = self._normalize_args(input, kwargs)
        resource = self.resource_fn(args_dict)

        extra_call_kwargs = dict(kwargs)
        if config is not None:
            extra_call_kwargs["config"] = config

        effective_ctx = caller_context or self._caller_context
        adapter_req = AdapterRequest(
            adapter_id="first_party:langchain",
            adapter_version="1.0.0",
            source_protocol="langchain",
            adapter_trust="first_party_verified",
            call_id=f"lc:{self.name}",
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
            fn=lambda _env, _dec: self._execute_underlying(input, extra_call_kwargs),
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
    )
