"""Deterministic, bounded JSON Schema subset validator for Actentra adapters."""

from __future__ import annotations

import json
import math
from typing import Any

_DEFAULT_MAX_DEPTH = 16
_DEFAULT_MAX_BYTES = 2 * 1024 * 1024  # 2 MiB
_SUPPORTED_TYPES = frozenset(
    {"object", "array", "string", "integer", "number", "boolean", "null"}
)


class SchemaValidationError(ValueError):
    """Raised when a value or schema definition violates strict validation rules."""

    def __init__(
        self,
        message: str,
        *,
        path: str = "$",
        code: str = "schema_validation_failed",
    ) -> None:
        super().__init__(message)
        self.path = path
        self.code = code

    def to_dict(self) -> dict[str, str]:
        return {"code": self.code, "path": self.path, "message": str(self)}


def _check_payload_size(value: Any, max_bytes: int) -> None:
    try:
        encoded = json.dumps(value, ensure_ascii=False, allow_nan=False).encode("utf-8")
    except (TypeError, ValueError) as exc:
        raise SchemaValidationError(
            f"Value is not valid finite JSON: {exc}",
            code="malformed_input",
        ) from exc
    if len(encoded) > max_bytes:
        raise SchemaValidationError(
            f"Payload exceeds maximum allowed size ({len(encoded)} > {max_bytes} bytes)",
            code="oversized_request",
        )


def validate_schema_definition(
    schema: Any,
    *,
    max_depth: int = _DEFAULT_MAX_DEPTH,
    _depth: int = 0,
    _path: str = "$",
) -> None:
    """Validate that a tool-supplied JSON Schema definition is structurally safe."""
    if _depth > max_depth:
        raise SchemaValidationError(
            f"Schema definition exceeds maximum depth ({max_depth})",
            path=_path,
            code="schema_too_deep",
        )
    if not isinstance(schema, dict):
        raise SchemaValidationError(
            f"Schema at {_path} must be an object, got {type(schema).__name__}",
            path=_path,
        )
    if "type" in schema:
        t = schema["type"]
        if isinstance(t, str):
            if t not in _SUPPORTED_TYPES:
                raise SchemaValidationError(f"Unsupported schema type {t!r}", path=_path)
        elif isinstance(t, list):
            if not t or not all(isinstance(x, str) and x in _SUPPORTED_TYPES for x in t):
                raise SchemaValidationError(f"Invalid schema type list {t!r}", path=_path)
        else:
            raise SchemaValidationError("Schema 'type' must be string or list", path=_path)

    props = schema.get("properties")
    if props is not None:
        if not isinstance(props, dict):
            raise SchemaValidationError("Schema 'properties' must be an object", path=_path)
        for k, sub in props.items():
            if not isinstance(k, str):
                raise SchemaValidationError("Schema property keys must be strings", path=_path)
            validate_schema_definition(
                sub, max_depth=max_depth, _depth=_depth + 1, _path=f"{_path}.properties.{k}"
            )

    req = schema.get("required")
    if req is not None and (not isinstance(req, list) or not all(isinstance(x, str) for x in req)):
        raise SchemaValidationError("Schema 'required' must be a list of strings", path=_path)

    add_props = schema.get("additionalProperties")
    if add_props is not None and not isinstance(add_props, (bool, dict)):
        raise SchemaValidationError(
            "Schema 'additionalProperties' must be boolean or schema object", path=_path
        )
    if isinstance(add_props, dict):
        validate_schema_definition(
            add_props,
            max_depth=max_depth,
            _depth=_depth + 1,
            _path=f"{_path}.additionalProperties",
        )

    items = schema.get("items")
    if items is not None:
        validate_schema_definition(
            items, max_depth=max_depth, _depth=_depth + 1, _path=f"{_path}.items"
        )


def _matches_json_type(value: Any, expected: str) -> bool:
    if expected == "null":
        return value is None
    if expected == "boolean":
        return isinstance(value, bool)
    if expected == "integer":
        return isinstance(value, int) and not isinstance(value, bool)
    if expected == "number":
        return (
            isinstance(value, (int, float))
            and not isinstance(value, bool)
            and not (isinstance(value, float) and (math.isnan(value) or math.isinf(value)))
        )
    if expected == "string":
        return isinstance(value, str)
    if expected == "array":
        return isinstance(value, list)
    if expected == "object":
        return isinstance(value, dict)
    return False


def _check_max_depth(value: Any, max_depth: int, depth: int = 0, path: str = "$") -> None:
    if depth > max_depth:
        raise SchemaValidationError(
            f"Input exceeds maximum nesting depth ({max_depth})",
            path=path,
            code="schema_too_deep",
        )
    if isinstance(value, dict):
        for k, v in value.items():
            _check_max_depth(v, max_depth, depth + 1, f"{path}.{k}")
    elif isinstance(value, list):
        for idx, item in enumerate(value):
            _check_max_depth(item, max_depth, depth + 1, f"{path}[{idx}]")


def validate_json_schema(
    value: Any,
    schema: dict[str, Any],
    *,
    max_depth: int = _DEFAULT_MAX_DEPTH,
    max_bytes: int = _DEFAULT_MAX_BYTES,
) -> None:
    """Strictly validate ``value`` against ``schema`` with bounded depth and size."""
    validate_schema_definition(schema, max_depth=max_depth)
    _check_payload_size(value, max_bytes)
    _check_max_depth(value, max_depth)
    _validate_node(value, schema, max_depth=max_depth, depth=0, path="$")


def _validate_node(
    value: Any,
    schema: dict[str, Any],
    *,
    max_depth: int,
    depth: int,
    path: str,
) -> None:
    if depth > max_depth:
        raise SchemaValidationError(
            f"Input exceeds maximum nesting depth ({max_depth})",
            path=path,
            code="schema_too_deep",
        )

    if "type" in schema:
        expected_type = schema["type"]
        allowed_types = [expected_type] if isinstance(expected_type, str) else expected_type
        if not any(_matches_json_type(value, t) for t in allowed_types):
            raise SchemaValidationError(
                f"Expected type {expected_type!r} at {path}, got {type(value).__name__}",
                path=path,
            )

    if "enum" in schema:
        enum_vals = schema["enum"]
        if not isinstance(enum_vals, list):
            raise SchemaValidationError("Schema 'enum' must be a list", path=path)
        if not any(value == ev and type(value) is type(ev) for ev in enum_vals):
            raise SchemaValidationError(
                f"Value at {path} is not in allowed enum {enum_vals!r}", path=path
            )

    if isinstance(value, str):
        min_len = schema.get("minLength")
        max_len = schema.get("maxLength")
        if isinstance(min_len, int) and len(value) < min_len:
            raise SchemaValidationError(
                f"String at {path} shorter than minLength {min_len}", path=path
            )
        if isinstance(max_len, int) and len(value) > max_len:
            raise SchemaValidationError(
                f"String at {path} exceeds maxLength {max_len}", path=path
            )

    if isinstance(value, (int, float)) and not isinstance(value, bool):
        minimum = schema.get("minimum")
        maximum = schema.get("maximum")
        if isinstance(minimum, (int, float)) and value < minimum:
            raise SchemaValidationError(
                f"Number at {path} is below minimum {minimum}", path=path
            )
        if isinstance(maximum, (int, float)) and value > maximum:
            raise SchemaValidationError(
                f"Number at {path} exceeds maximum {maximum}", path=path
            )

    if isinstance(value, list):
        min_items = schema.get("minItems")
        max_items = schema.get("maxItems")
        if isinstance(min_items, int) and len(value) < min_items:
            raise SchemaValidationError(
                f"Array at {path} has fewer than minItems {min_items}", path=path
            )
        if isinstance(max_items, int) and len(value) > max_items:
            raise SchemaValidationError(
                f"Array at {path} exceeds maxItems {max_items}", path=path
            )
        items_schema = schema.get("items")
        if isinstance(items_schema, dict):
            for idx, item in enumerate(value):
                _validate_node(
                    item,
                    items_schema,
                    max_depth=max_depth,
                    depth=depth + 1,
                    path=f"{path}[{idx}]",
                )

    if isinstance(value, dict):
        props = schema.get("properties", {})
        required = schema.get("required", [])
        for req_key in required:
            if req_key not in value:
                raise SchemaValidationError(
                    f"Missing required field '{req_key}' at {path}",
                    path=f"{path}.{req_key}",
                )
        add_props = schema.get("additionalProperties", True)
        for k, v in value.items():
            if not isinstance(k, str):
                raise SchemaValidationError("Object keys must be strings", path=path)
            if k in props:
                _validate_node(
                    v,
                    props[k],
                    max_depth=max_depth,
                    depth=depth + 1,
                    path=f"{path}.{k}",
                )
            elif add_props is False:
                raise SchemaValidationError(
                    f"Unknown field '{k}' is not permitted at {path}",
                    path=f"{path}.{k}",
                    code="unknown_field",
                )
            elif isinstance(add_props, dict):
                _validate_node(
                    v,
                    add_props,
                    max_depth=max_depth,
                    depth=depth + 1,
                    path=f"{path}.{k}",
                )
