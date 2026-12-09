"""Language-independent Gateway Communication Contract v1 for Actentra."""

from __future__ import annotations

from typing import Any, Literal

from actentra_core.adapters import (
    ADAPTER_CONTRACT_VERSION,
    AdapterRequest,
    AdapterValidationError,
    normalize_adapter_request,
)
from actentra_core.envelope import ProvenanceItem
from actentra_core.identity import CallerContext
from actentra_core.schema import SchemaValidationError, validate_json_schema

GATEWAY_PROTOCOL_VERSION = "1"
MAX_PROTOCOL_MESSAGE_BYTES = 2 * 1024 * 1024  # 2 MiB

_GATEWAY_REQUEST_SCHEMA: dict[str, Any] = {
    "type": "object",
    "required": ["protocol_version", "request_id", "adapter", "action"],
    "additionalProperties": False,
    "properties": {
        "protocol_version": {"type": "string", "minLength": 1},
        "request_id": {"type": "string", "minLength": 1},
        "session_id": {"type": "string", "minLength": 1},
        "execute": {"type": "boolean"},
        "adapter": {
            "type": "object",
            "required": ["id", "version", "source_protocol"],
            "additionalProperties": False,
            "properties": {
                "id": {"type": "string", "minLength": 1},
                "version": {"type": "string", "minLength": 1},
                "source_protocol": {"type": "string", "minLength": 1},
            },
        },
        "agent": {
            "type": "object",
            "additionalProperties": False,
            "properties": {
                "id": {"type": "string", "minLength": 1},
                "framework": {"type": "string", "minLength": 1},
                "model": {"type": "string", "minLength": 1},
            },
        },
        "action": {
            "type": "object",
            "required": ["tool", "verb", "resource", "params"],
            "additionalProperties": False,
            "properties": {
                "tool": {"type": "string", "minLength": 1},
                "verb": {
                    "type": "string",
                    "enum": ["read", "write", "delete", "exec", "network", "admin", "other"],
                },
                "resource": {"type": "string", "minLength": 1},
                "params": {"type": "object"},
                "idempotency_key": {"type": ["string", "null"]},
            },
        },
        "intent": {
            "type": ["object", "null"],
            "additionalProperties": False,
            "properties": {
                "user_goal": {"type": "string"},
                "declared_by": {"type": "string", "enum": ["human", "agent", "system"]},
            },
        },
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
    },
}


class GatewayProtocolError(ValueError):
    """Raised when a remote GatewayProtocol v1 message fails validation."""

    def __init__(
        self,
        message: str,
        *,
        code: str = "malformed_protocol_request",
        details: dict[str, Any] | None = None,
    ) -> None:
        super().__init__(message)
        self.code = code
        self.details = dict(details) if details else {}


def parse_gateway_request(
    raw: dict[str, Any],
    *,
    caller_context: CallerContext | None = None,
) -> tuple[AdapterRequest, bool, dict[str, Any]]:
    """Validate a GatewayRequest v1 JSON object and normalize it to AdapterRequest v1.

    Remote clients cannot elevate provenance to ``trusted`` or assert identity
    beyond what the transport-authenticated ``caller_context`` permits.
    """
    if not isinstance(raw, dict):
        raise GatewayProtocolError(
            f"Gateway request must be a JSON object, got {type(raw).__name__}",
            code="malformed_protocol_request",
        )
    if raw.get("protocol_version") != GATEWAY_PROTOCOL_VERSION:
        raise GatewayProtocolError(
            f"Unsupported gateway protocol_version: {raw.get('protocol_version')!r}",
            code="unsupported_protocol_version",
        )

    try:
        validate_json_schema(raw, _GATEWAY_REQUEST_SCHEMA, max_bytes=MAX_PROTOCOL_MESSAGE_BYTES)
    except SchemaValidationError as exc:
        raise GatewayProtocolError(
            str(exc),
            code=exc.code,
            details=exc.to_dict(),
        ) from exc

    adapter_obj = raw["adapter"]
    action_obj = raw["action"]
    agent_obj = raw.get("agent") or {}
    intent_obj = raw.get("intent")
    execute = bool(raw.get("execute", False))

    # Identity comes from transport-authenticated caller_context when available
    if caller_context is not None and caller_context.authenticated:
        requested_agent = agent_obj.get("id")
        if requested_agent is not None:
            req_agent_str = str(requested_agent)
            if not caller_context.is_agent_allowed(req_agent_str):
                raise GatewayProtocolError(
                    f"Authenticated principal '{caller_context.authenticated_identity}' "
                    f"is not authorized to act as agent '{req_agent_str}'",
                    code="unauthorized_identity",
                )
            agent_id = req_agent_str
        else:
            agent_id = caller_context.effective_principal_id
    else:
        agent_id = str(agent_obj.get("id") or "http-client")

    prov_items = tuple(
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
        for item in raw.get("provenance", [])
    )
    raw_decl = intent_obj.get("declared_by", "agent") if isinstance(intent_obj, dict) else "agent"
    decl_val: Literal["human", "agent", "system"] = (
        "human" if raw_decl == "human" else "system" if raw_decl == "system" else "agent"
    )

    # Remote protocol requests are untrusted_external unless operator-authenticated
    trust_tier: Literal["first_party_verified", "integrator_supplied", "untrusted_external"] = (
        "integrator_supplied"
        if (caller_context is not None and caller_context.is_trusted_operator)
        else "untrusted_external"
    )

    claimed_tenant = raw.get("tenant_id") or agent_obj.get("tenant_id")
    if (
        claimed_tenant is not None
        and caller_context is not None
        and str(claimed_tenant).strip() != caller_context.tenant_id
        and not caller_context.is_platform_admin
    ):
        raise GatewayProtocolError(
            f"Tenant substitution rejected: caller bound to '{caller_context.tenant_id}', "
            f"request claimed '{claimed_tenant}'",
            code="malformed_input",
        )

    adapter_req = AdapterRequest(
        contract_version=ADAPTER_CONTRACT_VERSION,
        adapter_id=adapter_obj["id"],
        adapter_version=adapter_obj["version"],
        source_protocol=adapter_obj["source_protocol"],
        adapter_trust=trust_tier,
        call_id=raw["request_id"],
        session_id=raw.get("session_id", "default"),
        agent_id=agent_id,
        tool=action_obj["tool"],
        verb=action_obj["verb"],
        resource=action_obj["resource"],
        params=dict(action_obj["params"]),
        provenance=prov_items,
        user_goal=intent_obj.get("user_goal") if isinstance(intent_obj, dict) else None,
        declared_by=decl_val,
        framework=str(agent_obj.get("framework", "custom")),
        model=str(agent_obj.get("model", "unknown")),
        idempotency_key=action_obj.get("idempotency_key"),
        caller_context=caller_context,
        tenant_id=str(claimed_tenant).strip() if claimed_tenant is not None else None,
    )

    try:
        envelope = normalize_adapter_request(adapter_req, max_bytes=MAX_PROTOCOL_MESSAGE_BYTES)
    except AdapterValidationError as exc:
        raise GatewayProtocolError(str(exc), code=exc.code, details=exc.details) from exc

    crossing_payload: dict[str, Any] = {
        "tool": envelope.action.tool,
        "verb": envelope.action.verb,
        "resource": envelope.action.resource,
        "params": dict(envelope.action.params),
        "session_id": envelope.session_id,
        "agent_id": envelope.agent.id,
        "framework": envelope.agent.framework,
        "model": envelope.agent.model,
        "provenance": [p.to_dict() for p in envelope.provenance],
    }
    if envelope.action.idempotency_key is not None:
        crossing_payload["idempotency_key"] = envelope.action.idempotency_key
    if envelope.intent is not None:
        crossing_payload["user_goal"] = envelope.intent.user_goal
        crossing_payload["declared_by"] = envelope.intent.declared_by

    return adapter_req, execute, crossing_payload


def build_gateway_response(
    *,
    request_id: str,
    crossing_resp: dict[str, Any],
) -> dict[str, Any]:
    """Format a CrossingResponse into the versioned GatewayResponse v1 contract."""
    crossing_id = str(crossing_resp.get("crossing_id", ""))
    verdict = str(crossing_resp.get("verdict", ""))
    outcome = crossing_resp.get("outcome")
    error = crossing_resp.get("error")

    status: str
    if "error" in crossing_resp and not crossing_resp.get("executed", False):
        status = "blocked"
    elif verdict == "ask":
        status = "approval_required"
    elif verdict in ("deny", "hold"):
        status = "blocked"
    elif isinstance(outcome, dict) and outcome.get("status") in (
        "success",
        "failure",
        "unknown",
        "blocked",
    ):
        status = str(outcome["status"])
    elif crossing_resp.get("executed") is False and verdict in ("allow", "allow_with_constraints"):
        status = "authorized"
    else:
        status = "unknown"

    return {
        "protocol_version": GATEWAY_PROTOCOL_VERSION,
        "request_id": request_id,
        "crossing_id": crossing_id,
        "correlation_id": crossing_id or request_id,
        "status": status,
        "verdict": verdict or None,
        "rule_id": crossing_resp.get("rule_id"),
        "executed": bool(crossing_resp.get("executed", False)),
        "outcome": outcome,
        "receipt_ref": (
            {
                "crossing_id": crossing_id,
                "canonical_hash": crossing_resp.get("canonical_hash"),
            }
            if crossing_id
            else None
        ),
        "error": error,
    }
