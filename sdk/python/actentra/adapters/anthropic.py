"""Anthropic tool_use / tool_result format adapter for Actentra.

Note: This is a format-compatible block/dictionary adapter for Anthropic's
``tool_use`` and ``tool_result`` message blocks. It does not bundle or invoke
the Anthropic SDK client directly.
"""

from __future__ import annotations

import inspect
from collections.abc import Callable
from typing import Any

from actentra.adapters.function_calling import (
    ProtectedTool,
    ResourceFn,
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

ADAPTER_ID = "first_party:anthropic_tool_use"
ADAPTER_VERSION = "1.0.0"


class AnthropicToolAdapter:
    """Mediates Anthropic ``tool_use`` blocks through Actentra's AdapterContract v1."""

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
        """Register a Python callable under a tool name with optional JSON Schema."""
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

    def execute_tool_use(
        self,
        tool_use_block: Any,
        *,
        provenance: list[ProvenanceItem] | tuple[ProvenanceItem, ...] = (),
        user_goal: str | None = None,
        caller_context: CallerContext | None = None,
        idempotency_key: str | None = None,
    ) -> dict[str, Any]:
        """Execute an Anthropic ``tool_use`` dict or SDK ``ToolUseBlock``."""
        if not isinstance(tool_use_block, dict):
            if (
                getattr(tool_use_block, "type", None) == "tool_use"
                and hasattr(tool_use_block, "name")
                and hasattr(tool_use_block, "input")
            ):
                tool_use_block = {
                    "type": "tool_use",
                    "id": getattr(tool_use_block, "id", None),
                    "name": getattr(tool_use_block, "name", None),
                    "input": getattr(tool_use_block, "input", None),
                }
            else:
                err_msg = (
                    f"Invalid tool_use payload type {type(tool_use_block).__name__}; expected dict"
                )
                if self._raise_on_blocked:
                    raise TypeError(err_msg)
                return self._error_result("toolu_default", err_msg)

        call_id_raw = tool_use_block.get("id")
        call_id = (
            call_id_raw.strip()
            if isinstance(call_id_raw, str) and call_id_raw.strip()
            else "toolu_default"
        )

        if tool_use_block.get("type") != "tool_use":
            err_msg = (
                f"Invalid Anthropic block type {tool_use_block.get('type')!r}; expected 'tool_use'"
            )
            if self._raise_on_blocked:
                raise ValueError(err_msg)
            return self._error_result(call_id, err_msg)

        raw_name = tool_use_block.get("name")
        if not isinstance(raw_name, str) or not raw_name.strip():
            err_msg = "Missing or invalid tool name; expected non-empty string"
            if self._raise_on_blocked:
                raise ValueError(err_msg)
            return self._error_result(call_id, err_msg)

        if "input" not in tool_use_block:
            err_msg = f"Missing 'input' for tool '{raw_name}'"
            if self._raise_on_blocked:
                raise ValueError(err_msg)
            return self._error_result(call_id, err_msg)

        raw_input = tool_use_block["input"]
        if not isinstance(raw_input, dict):
            err_msg = f"Invalid tool 'input' type {type(raw_input).__name__}; expected JSON object"
            if self._raise_on_blocked:
                raise TypeError(err_msg)
            return self._error_result(call_id, err_msg)

        tool_obj = self._tools.get(raw_name)
        if tool_obj is None:
            err_msg = f"Tool '{raw_name}' is not registered with Actentra AnthropicToolAdapter"
            if self._raise_on_blocked:
                raise KeyError(err_msg)
            return self._error_result(call_id, err_msg)

        try:
            resource = tool_obj.resource_fn(dict(raw_input))
        except Exception as exc:
            err_msg = f"Failed to compute resource identifier for '{raw_name}': {exc}"
            if self._raise_on_blocked:
                raise
            return self._error_result(call_id, err_msg)

        effective_ctx = caller_context or self._caller_context
        adapter_req = AdapterRequest(
            adapter_id=ADAPTER_ID,
            adapter_version=ADAPTER_VERSION,
            source_protocol="anthropic_tool_use",
            adapter_trust="first_party_verified",
            call_id=call_id,
            session_id=self._boundary._session_id,
            agent_id=self._boundary._agent_id,
            tool=tool_obj.name,
            verb=tool_obj.verb,
            resource=resource,
            params=dict(raw_input),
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
                fn=lambda _env, _dec: self._invoke_callable(tool_obj.fn, dict(raw_input)),
                caller_context=effective_ctx,
                raise_on_postcondition_failure=True,
            )
            content_str = (
                canonicalize_json(result) if isinstance(result, (dict, list)) else str(result)
            )
            return {
                "type": "tool_result",
                "tool_use_id": call_id,
                "content": content_str,
                "is_error": False,
            }
        except AdapterValidationError as exc:
            if self._raise_on_blocked:
                raise
            return self._error_result(call_id, f"Validation failed ({exc.code}): {exc}")
        except ActionBlockedError as exc:
            if self._raise_on_blocked:
                raise
            return self._error_result(call_id, f"Blocked by Actentra policy: {exc}")
        except PostconditionFailedError as exc:
            if self._raise_on_blocked:
                raise
            return self._error_result(
                call_id,
                f"Postcondition verification {exc.outcome_status}: {exc}",
                details=exc.to_outcome_summary(),
            )
        except Exception as exc:
            if self._raise_on_blocked:
                raise
            return self._error_result(call_id, f"Tool execution failed: {type(exc).__name__}")

    def execute_message_tools(
        self,
        message_or_blocks: Any,
        *,
        provenance: list[ProvenanceItem] | tuple[ProvenanceItem, ...] = (),
        user_goal: str | None = None,
        caller_context: CallerContext | None = None,
        idempotency_key: str | None = None,
    ) -> list[dict[str, Any]]:
        """Execute all ``tool_use`` blocks from an Anthropic ``Message`` or content list."""
        if isinstance(message_or_blocks, (list, tuple)):
            blocks = list(message_or_blocks)
        elif hasattr(message_or_blocks, "content") and isinstance(
            message_or_blocks.content, (list, tuple)
        ):
            blocks = list(message_or_blocks.content)
        else:
            raise TypeError(
                f"Expected Anthropic Message or content blocks list, "
                f"got {type(message_or_blocks).__name__}"
            )
        results: list[dict[str, Any]] = []
        for block in blocks:
            b_type = block.get("type") if isinstance(block, dict) else getattr(block, "type", None)
            if b_type == "tool_use":
                results.append(
                    self.execute_tool_use(
                        block,
                        provenance=provenance,
                        user_goal=user_goal,
                        caller_context=caller_context,
                        idempotency_key=idempotency_key,
                    )
                )
        return results

    def _invoke_callable(self, fn: Callable[..., Any], args: dict[str, Any]) -> Any:
        sig = inspect.signature(fn)
        has_varkw = any(p.kind == inspect.Parameter.VAR_KEYWORD for p in sig.parameters.values())
        if has_varkw:
            return fn(**args)
        filtered = {k: v for k, v in args.items() if k in sig.parameters}
        return fn(**filtered)

    def _error_result(
        self,
        tool_use_id: str,
        error_message: str,
        *,
        details: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        payload: dict[str, Any] = {"error": error_message}
        if details:
            payload.update(details)
        return {
            "type": "tool_result",
            "tool_use_id": tool_use_id,
            "content": canonicalize_json(payload),
            "is_error": True,
        }
