"""Versioned AdapterContract and canonical action normalization for Actentra."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Literal

from actentra_core.canonicalize import canonicalize_unicode
from actentra_core.envelope import (
    ActionEnvelope,
    EnvelopeError,
    ProvenanceItem,
    build_envelope,
)
from actentra_core.identity import (
    DEFAULT_TENANT_ID,
    CallerContext,
    IdentitySecurityError,
    resolve_authenticated_tenant_id,
)
from actentra_core.provenance import (
    ProvenanceError,
    sanitize_caller_provenance,
    validate_provenance_chain,
)
from actentra_core.schema import SchemaValidationError, validate_json_schema

ADAPTER_CONTRACT_VERSION = "1"
_MAX_ADAPTER_PAYLOAD_BYTES = 2 * 1024 * 1024  # 2 MiB

AdapterTrustLevel = Literal["first_party_verified", "integrator_supplied", "untrusted_external"]
_VALID_ADAPTER_TRUST: frozenset[str] = frozenset(
    {"first_party_verified", "integrator_supplied", "untrusted_external"}
)

AdapterErrorCode = Literal[
    "malformed_input",
    "schema_validation_failed",
    "unsupported_version",
    "unsupported_operation",
    "unauthorized_identity",
    "resource_conflict",
    "blocked_policy",
    "execution_failed",
    "outcome_unknown",
]

_ADAPTER_REQUEST_SCHEMA: dict[str, Any] = {
    "type": "object",
    "required": [
        "contract_version",
        "adapter_id",
        "adapter_version",
        "source_protocol",
        "adapter_trust",
        "call_id",
        "session_id",
        "agent_id",
        "tool",
        "verb",
        "resource",
        "params",
    ],
    "additionalProperties": False,
    "properties": {
        "contract_version": {"type": "string", "minLength": 1},
        "adapter_id": {"type": "string", "minLength": 1},
        "adapter_version": {"type": "string", "minLength": 1},
        "source_protocol": {"type": "string", "minLength": 1},
        "adapter_trust": {
            "type": "string",
            "enum": ["first_party_verified", "integrator_supplied", "untrusted_external"],
        },
        "call_id": {"type": "string", "minLength": 1},
        "session_id": {"type": "string", "minLength": 1},
        "agent_id": {"type": "string", "minLength": 1},
        "tool": {"type": "string", "minLength": 1},
        "verb": {
            "type": "string",
            "enum": ["read", "write", "delete", "exec", "network", "admin", "other"],
        },
        "resource": {"type": "string", "minLength": 1},
        "params": {"type": "object"},
        "provenance": {
            "type": "array",
            "items": {
                "type": "object",
                "required": ["source", "trust"],
                "additionalProperties": False,
                "properties": {
                    "source": {"type": "string", "minLength": 1},
                    "trust": {"type": "string", "enum": ["trusted", "untrusted", "unknown"]},
                    "origin_type": {"type": "string", "minLength": 1},
                    "content_digest": {"type": ["string", "null"]},
                    "verified": {"type": "boolean"},
                    "issuer": {"type": ["string", "null"]},
                    "parent_ids": {"type": "array", "items": {"type": "string"}},
                    "transformation": {"type": ["string", "null"]},
                    "item_id": {"type": ["string", "null"]},
                    "provenance_version": {"type": "string"},
                },
            },
        },
        "user_goal": {"type": ["string", "null"]},
        "declared_by": {"type": "string", "enum": ["human", "agent", "system"]},
        "framework": {"type": "string", "minLength": 1},
        "model": {"type": "string", "minLength": 1},
        "idempotency_key": {"type": ["string", "null"]},
        "schema_digest": {"type": ["string", "null"]},
        "tenant_id": {"type": ["string", "null"]},
    },
}


class AdapterValidationError(ValueError):
    """Raised when an adapter request fails contract or schema validation."""

    def __init__(
        self,
        message: str,
        *,
        code: AdapterErrorCode = "malformed_input",
        details: dict[str, Any] | None = None,
    ) -> None:
        super().__init__(message)
        self.code = code
        self.details = dict(details) if details else {}


@dataclass(frozen=True, slots=True)
class AdapterRequest:
    """Versioned canonical adapter request (AdapterContract v1)."""

    adapter_id: str
    adapter_version: str
    source_protocol: str
    call_id: str
    session_id: str
    agent_id: str
    tool: str
    verb: str
    resource: str
    params: dict[str, Any]
    contract_version: str = ADAPTER_CONTRACT_VERSION
    adapter_trust: AdapterTrustLevel = "integrator_supplied"
    provenance: tuple[ProvenanceItem, ...] = ()
    user_goal: str | None = None
    declared_by: Literal["human", "agent", "system"] = "agent"
    framework: str = "custom"
    model: str = "unknown"
    idempotency_key: str | None = None
    schema_digest: str | None = None
    caller_context: CallerContext | None = None
    tenant_id: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "contract_version": self.contract_version,
            "adapter_id": self.adapter_id,
            "adapter_version": self.adapter_version,
            "source_protocol": self.source_protocol,
            "adapter_trust": self.adapter_trust,
            "call_id": self.call_id,
            "session_id": self.session_id,
            "agent_id": self.agent_id,
            "tool": self.tool,
            "verb": self.verb,
            "resource": self.resource,
            "params": dict(self.params),
            "provenance": [p.to_dict() for p in self.provenance],
            "user_goal": self.user_goal,
            "declared_by": self.declared_by,
            "framework": self.framework,
            "model": self.model,
            "idempotency_key": self.idempotency_key,
            "schema_digest": self.schema_digest,
        }


@dataclass(frozen=True, slots=True)
class AdapterResponse:
    """Versioned canonical adapter response (AdapterContract v1)."""

    call_id: str
    crossing_id: str
    status: Literal["success", "failure", "unknown", "blocked"]
    result: Any = None
    error: str | None = None
    error_code: AdapterErrorCode | None = None
    contract_version: str = ADAPTER_CONTRACT_VERSION

    def to_dict(self) -> dict[str, Any]:
        return {
            "contract_version": self.contract_version,
            "call_id": self.call_id,
            "crossing_id": self.crossing_id,
            "status": self.status,
            "result": self.result,
            "error": self.error,
            "error_code": self.error_code,
        }


def _coerce_adapter_request(raw: AdapterRequest | dict[str, Any]) -> AdapterRequest:
    if isinstance(raw, AdapterRequest):
        if raw.contract_version != ADAPTER_CONTRACT_VERSION:
            raise AdapterValidationError(
                f"Unsupported AdapterContract version: {raw.contract_version!r}",
                code="unsupported_version",
            )
        if raw.adapter_trust not in _VALID_ADAPTER_TRUST:
            raise AdapterValidationError(
                f"Invalid adapter_trust: {raw.adapter_trust!r}",
                code="malformed_input",
            )
        if not isinstance(raw.params, dict):
            raise AdapterValidationError(
                f"AdapterRequest.params must be a dict, got {type(raw.params).__name__}",
                code="malformed_input",
            )
        return raw

    if not isinstance(raw, dict):
        raise AdapterValidationError(
            f"AdapterRequest payload must be an object, got {type(raw).__name__}",
            code="malformed_input",
        )
    if raw.get("contract_version") != ADAPTER_CONTRACT_VERSION:
        raise AdapterValidationError(
            f"Unsupported AdapterContract version: {raw.get('contract_version')!r}",
            code="unsupported_version",
        )
    try:
        validate_json_schema(raw, _ADAPTER_REQUEST_SCHEMA, max_bytes=_MAX_ADAPTER_PAYLOAD_BYTES)
    except SchemaValidationError as exc:
        raise AdapterValidationError(
            str(exc),
            code="schema_validation_failed",
            details=exc.to_dict(),
        ) from exc

    prov_list: list[ProvenanceItem] = []
    for item in raw.get("provenance", []):
        prov_list.append(
            ProvenanceItem(
                source=item["source"],
                trust=item["trust"],
                origin_type=str(item.get("origin_type", "unknown")),
                content_digest=item.get("content_digest"),
                verified=bool(item.get("verified", False)),
                issuer=item.get("issuer"),
                parent_ids=tuple(str(p) for p in item.get("parent_ids", ())),
                transformation=item.get("transformation"),
                item_id=item.get("item_id"),
                provenance_version=str(item.get("provenance_version", "1")),
            )
        )

    raw_decl = raw.get("declared_by", "agent")
    decl_val: Literal["human", "agent", "system"] = (
        "human" if raw_decl == "human" else "system" if raw_decl == "system" else "agent"
    )
    trust_val = raw["adapter_trust"]
    adapter_trust: AdapterTrustLevel = (
        "first_party_verified"
        if trust_val == "first_party_verified"
        else "untrusted_external"
        if trust_val == "untrusted_external"
        else "integrator_supplied"
    )
    return AdapterRequest(
        contract_version=raw["contract_version"],
        adapter_id=raw["adapter_id"],
        adapter_version=raw["adapter_version"],
        source_protocol=raw["source_protocol"],
        adapter_trust=adapter_trust,
        call_id=raw["call_id"],
        session_id=raw["session_id"],
        agent_id=raw["agent_id"],
        tool=raw["tool"],
        verb=raw["verb"],
        resource=raw["resource"],
        params=dict(raw["params"]),
        provenance=tuple(prov_list),
        user_goal=raw.get("user_goal"),
        declared_by=decl_val,
        framework=raw.get("framework", "custom"),
        model=raw.get("model", "unknown"),
        idempotency_key=raw.get("idempotency_key"),
        schema_digest=raw.get("schema_digest"),
    )


def normalize_adapter_request(
    request: AdapterRequest | dict[str, Any],
    *,
    input_schema: dict[str, Any] | None = None,
    max_bytes: int = _MAX_ADAPTER_PAYLOAD_BYTES,
) -> ActionEnvelope:
    """Validate an AdapterRequest v1 and normalize it into a canonical ActionEnvelope.

    Untrusted external adapters cannot elevate provenance to ``trusted``; any
    self-asserted ``trusted`` provenance from an ``untrusted_external`` adapter
    is downgraded to ``unknown``.
    """
    req = _coerce_adapter_request(request)

    if input_schema is not None:
        try:
            validate_json_schema(req.params, input_schema, max_bytes=max_bytes)
        except SchemaValidationError as exc:
            raise AdapterValidationError(
                f"Parameter schema validation failed: {exc}",
                code="schema_validation_failed",
                details=exc.to_dict(),
            ) from exc

    # Validate adapter metadata strings
    for field_name, val in (
        ("adapter_id", req.adapter_id),
        ("adapter_version", req.adapter_version),
        ("source_protocol", req.source_protocol),
        ("call_id", req.call_id),
    ):
        if not isinstance(val, str) or not canonicalize_unicode(val).strip():
            raise AdapterValidationError(
                f"AdapterRequest.{field_name} must be a non-empty string",
                code="malformed_input",
            )

    # Enforce provenance bounds and trust ceiling for untrusted/non-operator adapters
    try:
        validate_provenance_chain(req.provenance)
        allow_verified_trusted = req.adapter_trust == "first_party_verified" or (
            req.adapter_trust == "integrator_supplied"
            and (req.caller_context is None or req.caller_context.is_trusted_operator)
        )
        if req.adapter_trust == "untrusted_external":
            allow_verified_trusted = False
        if not allow_verified_trusted:
            effective_prov = list(
                sanitize_caller_provenance(req.provenance, allow_verified_trusted=False)
            )
        else:
            effective_prov = list(req.provenance)
    except ProvenanceError as exc:
        raise AdapterValidationError(
            f"Provenance validation failed: {exc}",
            code="malformed_input",
        ) from exc

    if req.adapter_trust == "untrusted_external" and not effective_prov:
        effective_prov.append(
            ProvenanceItem(source=f"adapter:{req.adapter_id}", trust="unknown")
        )

    try:
        eff_tenant = resolve_authenticated_tenant_id(
            req.caller_context,
            req.tenant_id,
            require_explicit=False,
        )
    except IdentitySecurityError as exc:
        raise AdapterValidationError(
            f"Tenant validation failed: {exc}",
            code="malformed_input",
        ) from exc

    try:
        return build_envelope(
            tool=req.tool,
            verb=req.verb,
            resource=req.resource,
            params=req.params,
            session_id=req.session_id,
            agent_id=req.agent_id,
            framework=req.framework,
            model=req.model,
            user_goal=req.user_goal,
            declared_by=req.declared_by,
            provenance=effective_prov,
            idempotency_key=req.idempotency_key,
            tenant_id=eff_tenant or DEFAULT_TENANT_ID,
        )
    except EnvelopeError as exc:
        raise AdapterValidationError(
            f"Canonical normalization failed: {exc}",
            code="malformed_input",
        ) from exc
