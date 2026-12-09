"""Google GenAI (google-genai) FunctionCall / FunctionResponse adapter for Actentra."""

from __future__ import annotations

import inspect
from collections.abc import Callable, Sequence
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
from actentra_core.envelope import ProvenanceItem
from actentra_core.identity import CallerContext
from actentra_core.schema import validate_schema_definition

ADAPTER_ID = "first_party:google_genai"
ADAPTER_VERSION = "1.0.0"


class GoogleGenAIToolAdapter:
    """Mediates Google GenAI ``FunctionCall`` payloads through Actentra's AdapterContract v1."""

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

    def execute_function_call(
        self,
        function_call: Any,
        *,
        provenance: list[ProvenanceItem] | tuple[ProvenanceItem, ...] = (),
        user_goal: str | None = None,
        caller_context: CallerContext | None = None,
        idempotency_key: str | None = None,
    ) -> dict[str, Any]:
        """Execute a Google GenAI FunctionCall (dict or SDK object) and return function_response."""
        if isinstance(function_call, dict):
            # Support both {"function_call": {...}} wrapper and direct {"name", "args"}
            inner = function_call.get("function_call", function_call)
            if not isinstance(inner, dict):
                err = (
                    f"Invalid function_call payload type {type(inner).__name__}; expected dict"
                )
                if self._raise_on_blocked:
                    raise TypeError(err)
                return self._error_response(
                    "genai_default", "unknown", err, status="validation_failed"
                )
            raw_id = inner.get("id")
            raw_name = inner.get("name")
            has_args = "args" in inner
            raw_args = inner.get("args")
        elif hasattr(function_call, "function_call") and getattr(
            function_call, "function_call", None
        ) is not None:
            fc_obj = function_call.function_call
            raw_id = getattr(fc_obj, "id", None)
            raw_name = getattr(fc_obj, "name", None)
            has_args = hasattr(fc_obj, "args")
            raw_args = getattr(fc_obj, "args", None)
        elif hasattr(function_call, "name") and hasattr(function_call, "args"):
            raw_id = getattr(function_call, "id", None)
            raw_name = getattr(function_call, "name", None)
            has_args = True
            raw_args = getattr(function_call, "args", None)
        else:
            err = (
                f"Invalid function_call payload type {type(function_call).__name__}; expected dict"
            )
            if self._raise_on_blocked:
                raise TypeError(err)
            return self._error_response("genai_default", "unknown", err, status="validation_failed")

        call_id = raw_id.strip() if isinstance(raw_id, str) and raw_id.strip() else "genai_default"
        if not isinstance(raw_name, str) or not raw_name.strip():
            err = "Missing or invalid tool name; expected non-empty string"
            if self._raise_on_blocked:
                raise ValueError(err)
            return self._error_response(call_id, "unknown", err, status="validation_failed")
        tool_name = raw_name.strip()

        if not has_args or not isinstance(raw_args, dict):
            err = f"Invalid or missing 'args' for tool '{tool_name}'; expected dict"
            if self._raise_on_blocked:
                raise TypeError(err)
            return self._error_response(call_id, tool_name, err, status="validation_failed")

        tool_obj = self._tools.get(tool_name)
        if tool_obj is None:
            err = f"Tool '{tool_name}' is not registered with Actentra GoogleGenAIToolAdapter"
            if self._raise_on_blocked:
                raise KeyError(err)
            return self._error_response(call_id, tool_name, err, status="blocked")

        try:
            resource = tool_obj.resource_fn(dict(raw_args))
        except Exception as exc:
            err = f"Failed to compute resource identifier for '{tool_name}': {exc}"
            if self._raise_on_blocked:
                raise
            return self._error_response(call_id, tool_name, err, status="validation_failed")

        effective_ctx = caller_context or self._caller_context
        adapter_req = AdapterRequest(
            adapter_id=ADAPTER_ID,
            adapter_version=ADAPTER_VERSION,
            source_protocol="google_genai",
            adapter_trust="first_party_verified",
            call_id=call_id,
            session_id=self._boundary._session_id,
            agent_id=self._boundary._agent_id,
            tool=tool_obj.name,
            verb=tool_obj.verb,
            resource=resource,
            params=dict(raw_args),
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
                fn=lambda _env, _dec: self._invoke_callable(tool_obj.fn, dict(raw_args)),
                caller_context=effective_ctx,
                raise_on_postcondition_failure=True,
            )
            resp_payload = result if isinstance(result, dict) else {"result": result}
            return {
                "function_response": {
                    "id": call_id,
                    "name": tool_name,
                    "response": resp_payload,
                },
                "is_error": False,
            }
        except AdapterValidationError as exc:
            if self._raise_on_blocked:
                raise
            return self._error_response(
                call_id,
                tool_name,
                f"Validation failed ({exc.code}): {exc}",
                status="validation_failed",
            )
        except ActionBlockedError as exc:
            if self._raise_on_blocked:
                raise
            return self._error_response(
                call_id,
                tool_name,
                f"Blocked by Actentra policy: {exc}",
                status="blocked",
            )
        except PostconditionFailedError as exc:
            if self._raise_on_blocked:
                raise
            return self._error_response(
                call_id,
                tool_name,
                f"Postcondition verification {exc.outcome_status}: {exc}",
                status="unknown" if exc.outcome_status == "unknown" else "failure",
                details=exc.to_outcome_summary(),
            )
        except Exception as exc:
            if self._raise_on_blocked:
                raise
            return self._error_response(
                call_id,
                tool_name,
                f"Tool execution failed: {type(exc).__name__}",
                status="failure",
            )

    def execute_response_calls(
        self,
        response_or_calls: Any,
        *,
        provenance: list[ProvenanceItem] | tuple[ProvenanceItem, ...] = (),
        user_goal: str | None = None,
        caller_context: CallerContext | None = None,
        idempotency_key: str | None = None,
    ) -> list[dict[str, Any]]:
        """Execute all FunctionCalls from a GenerateContentResponse, parts list, or call list."""
        calls: list[Any]
        if isinstance(response_or_calls, Sequence) and not isinstance(
            response_or_calls, (str, bytes)
        ):
            calls = []
            for item in response_or_calls:
                if isinstance(item, dict) and "function_call" in item:
                    calls.append(item)
                elif hasattr(item, "function_call") and getattr(item, "function_call", None):
                    calls.append(item.function_call)
                elif isinstance(item, dict) or (hasattr(item, "name") and hasattr(item, "args")):
                    calls.append(item)
        elif hasattr(response_or_calls, "function_calls") and response_or_calls.function_calls:
            calls = list(response_or_calls.function_calls)
        elif hasattr(response_or_calls, "candidates") and response_or_calls.candidates:
            cand = response_or_calls.candidates[0]
            content = getattr(cand, "content", None)
            parts = getattr(content, "parts", None) or ()
            calls = [
                p.function_call
                for p in parts
                if getattr(p, "function_call", None) is not None
            ]
        else:
            raise TypeError(
                f"Expected Google GenAI response or sequence of FunctionCalls, "
                f"got {type(response_or_calls).__name__}"
            )
        return [
            self.execute_function_call(
                fc,
                provenance=provenance,
                user_goal=user_goal,
                caller_context=caller_context,
                idempotency_key=idempotency_key,
            )
            for fc in calls
        ]

    def _invoke_callable(self, fn: Callable[..., Any], args: dict[str, Any]) -> Any:
        sig = inspect.signature(fn)
        has_varkw = any(p.kind == inspect.Parameter.VAR_KEYWORD for p in sig.parameters.values())
        if has_varkw:
            return fn(**args)
        filtered = {k: v for k, v in args.items() if k in sig.parameters}
        return fn(**filtered)

    def _error_response(
        self,
        call_id: str,
        name: str,
        error_message: str,
        *,
        status: str,
        details: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        resp_body: dict[str, Any] = {"error": error_message, "status": status}
        if details:
            resp_body.update(details)
        return {
            "function_response": {
                "id": call_id,
                "name": name,
                "response": resp_body,
            },
            "is_error": True,
        }
