"""Action Envelope builder and canonical contract for Actentra."""

from __future__ import annotations

import os
import time
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any, Literal

from actentra_core.canonicalize import (
    CanonicalizationError,
    canonicalize_resource,
    canonicalize_unicode,
    hash_canonical,
)

_CROCKFORD = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"
_VALID_VERBS: frozenset[str] = frozenset(
    {"read", "write", "delete", "exec", "network", "admin", "other"}
)
_VALID_TRUST: frozenset[str] = frozenset({"trusted", "untrusted", "unknown"})
_VALID_DECLARED_BY: frozenset[str] = frozenset({"human", "agent", "system"})
_VALID_ORIGIN_TYPES: frozenset[str] = frozenset(
    {
        "user_input",
        "app_input",
        "internal_system",
        "external_api",
        "retrieved_document",
        "tool_output",
        "agent_output",
        "untrusted_external",
        "unknown",
    }
)


class EnvelopeError(ValueError):
    """Raised when an Action Envelope cannot be constructed or validated."""


CANONICAL_TOOL_VERBS: dict[str, frozenset[str]] = {
    "fs.list": frozenset({"read"}),
    "fs.read": frozenset({"read"}),
    "fs.write": frozenset({"write"}),
    "fs.delete": frozenset({"delete"}),
    "read_file": frozenset({"read"}),
    "list_dir": frozenset({"read"}),
    "list_directory": frozenset({"read"}),
    "write_file": frozenset({"write"}),
    "edit_file": frozenset({"write"}),
    "delete_file": frozenset({"delete"}),
    "remove_file": frozenset({"delete"}),
    "http.get": frozenset({"read", "network"}),
    "http.head": frozenset({"read", "network"}),
    "http.options": frozenset({"read", "network"}),
    "http.post": frozenset({"write", "network"}),
    "http.put": frozenset({"write", "network"}),
    "http.patch": frozenset({"write", "network"}),
    "http.delete": frozenset({"delete", "network"}),
    "exec.run": frozenset({"exec"}),
    "shell.exec": frozenset({"exec"}),
    "shell.execute": frozenset({"exec"}),
    "command.run": frozenset({"exec"}),
    "run_command": frozenset({"exec"}),
    "execute_command": frozenset({"exec"}),
    "policy.activate": frozenset({"admin"}),
    "policy.rollback": frozenset({"admin"}),
    "tenant.create": frozenset({"admin"}),
}

_HTTP_METHOD_VERBS: dict[str, frozenset[str]] = {
    "GET": frozenset({"read", "network"}),
    "HEAD": frozenset({"read", "network"}),
    "OPTIONS": frozenset({"read", "network"}),
    "POST": frozenset({"write", "network"}),
    "PUT": frozenset({"write", "network"}),
    "PATCH": frozenset({"write", "network"}),
    "DELETE": frozenset({"delete", "network"}),
}


def normalize_allowed_verbs(
    allowed_verbs: str | list[str] | tuple[str, ...] | set[str] | frozenset[str],
) -> frozenset[str]:
    """Normalize and validate registered operation verbs fail-closed."""
    raw_items = [allowed_verbs] if isinstance(allowed_verbs, str) else list(allowed_verbs)
    out: set[str] = set()
    for item in raw_items:
        clean = canonicalize_unicode(str(item)).strip().lower()
        if clean not in _VALID_VERBS:
            raise EnvelopeError(
                f"Invalid registered verb {clean!r}; expected one of {sorted(_VALID_VERBS)}"
            )
        out.add(clean)
    if not out:
        raise EnvelopeError("Registered tool must specify at least one valid allowed verb")
    return frozenset(out)


def validate_operation_identity(
    tool: str,
    verb: str,
    *,
    registered_verbs: frozenset[str] | None = None,
    params: dict[str, Any] | None = None,
) -> str:
    """Enforce canonical operation identity between tool, verb, and registration metadata."""
    clean_tool = canonicalize_unicode(tool).strip().lower()
    clean_verb = canonicalize_unicode(verb).strip().lower()
    if not clean_tool:
        raise EnvelopeError("tool must be non-empty")
    if clean_verb not in _VALID_VERBS:
        raise EnvelopeError(f"Invalid verb {clean_verb!r}; expected one of {sorted(_VALID_VERBS)}")

    if registered_verbs is not None:
        if not registered_verbs:
            raise EnvelopeError(f"Registered tool {clean_tool!r} has no allowed verbs")
        if clean_verb not in registered_verbs:
            raise EnvelopeError(
                f"Operation identity mismatch: tool {clean_tool!r} requires verb in "
                f"{sorted(registered_verbs)}, got {clean_verb!r}"
            )

    canonical_verbs = CANONICAL_TOOL_VERBS.get(clean_tool)
    if canonical_verbs is not None and clean_verb not in canonical_verbs:
        raise EnvelopeError(
            f"Operation identity mismatch: canonical tool {clean_tool!r} requires verb in "
            f"{sorted(canonical_verbs)}, got {clean_verb!r}"
        )

    if (
        clean_tool == "http.request" or clean_tool.startswith(("http.", "net.http", "webhook."))
    ) and isinstance(params, dict):
        raw_method = params.get("method")
        if isinstance(raw_method, str) and raw_method.strip():
            method_up = raw_method.strip().upper()
            expected = (
                frozenset({"write", "network"})
                if clean_tool.startswith("webhook.") and method_up in ("GET", "HEAD", "OPTIONS")
                else _HTTP_METHOD_VERBS.get(method_up)
            )
            if expected is not None and clean_verb not in expected:
                raise EnvelopeError(
                    f"Operation identity mismatch: HTTP {method_up} on {clean_tool!r} "
                    f"requires verb in {sorted(expected)}, got {clean_verb!r}"
                )

    return clean_verb


def generate_crossing_id() -> str:
    """Generate a 26-character Crockford Base32 ULID without external deps."""
    ts_ms = int(time.time() * 1000) & ((1 << 48) - 1)
    rand_bytes = os.urandom(10)
    value = (ts_ms << 80) | int.from_bytes(rand_bytes, "big")
    chars = ["0"] * 26
    for i in range(25, -1, -1):
        chars[i] = _CROCKFORD[value & 0x1F]
        value >>= 5
    return "".join(chars)


def utc_now_iso() -> str:
    """Return current UTC timestamp formatted in ISO-8601 Z format."""
    return datetime.now(UTC).isoformat(timespec="milliseconds").replace("+00:00", "Z")


@dataclass(frozen=True, slots=True)
class AgentInfo:
    id: str
    framework: str = "custom"
    model: str = "unknown"

    def to_dict(self) -> dict[str, str]:
        return {
            "id": self.id,
            "framework": self.framework,
            "model": self.model,
        }


@dataclass(frozen=True, slots=True)
class IntentInfo:
    user_goal: str
    declared_by: Literal["human", "agent", "system"] = "agent"

    def to_dict(self) -> dict[str, str]:
        return {
            "user_goal": self.user_goal,
            "declared_by": self.declared_by,
        }


@dataclass(frozen=True, slots=True)
class ProvenanceItem:
    source: str
    trust: Literal["trusted", "untrusted", "unknown"] = "unknown"
    origin_type: str = "unknown"
    content_digest: str | None = None
    verified: bool = False
    issuer: str | None = None
    parent_ids: tuple[str, ...] = ()
    transformation: str | None = None
    item_id: str | None = None
    provenance_version: str = "1"

    def to_dict(self) -> dict[str, Any]:
        d: dict[str, Any] = {
            "source": self.source,
            "trust": self.trust,
        }
        if self.origin_type != "unknown":
            d["origin_type"] = self.origin_type
        if self.content_digest is not None:
            d["content_digest"] = self.content_digest
        if self.verified:
            d["verified"] = self.verified
        if self.issuer is not None:
            d["issuer"] = self.issuer
        if self.parent_ids:
            d["parent_ids"] = list(self.parent_ids)
        if self.transformation is not None:
            d["transformation"] = self.transformation
        if self.item_id is not None:
            d["item_id"] = self.item_id
        if self.provenance_version != "1":
            d["provenance_version"] = self.provenance_version
        return d

    def to_canonical_dict(self) -> dict[str, Any]:
        """Full canonical representation including all Phase 4 provenance fields."""
        return {
            "provenance_version": self.provenance_version,
            "item_id": self.item_id,
            "source": self.source,
            "trust": self.trust,
            "origin_type": self.origin_type,
            "content_digest": self.content_digest,
            "verified": self.verified,
            "issuer": self.issuer,
            "parent_ids": list(self.parent_ids),
            "transformation": self.transformation,
        }


@dataclass(frozen=True, slots=True)
class ActionSpec:
    tool: str
    verb: str
    resource: str
    params: dict[str, Any] = field(default_factory=dict)
    idempotency_key: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "tool": self.tool,
            "verb": self.verb,
            "resource": self.resource,
            "params": dict(self.params),
            "idempotency_key": self.idempotency_key,
        }


@dataclass(frozen=True, slots=True)
class ActionEnvelope:
    """Canonicalized, hashed action request evaluated by Actentra."""

    envelope_version: str
    crossing_id: str
    session_id: str
    agent: AgentInfo
    action: ActionSpec
    canonical_hash: str
    ts: str
    intent: IntentInfo | None = None
    provenance: tuple[ProvenanceItem, ...] = ()
    tenant_id: str = "default"

    @property
    def max_taint(self) -> str:
        """Return highest-concern trust label across provenance entries.

        Unknown/empty provenance never defaults to ``trusted``.
        """
        if not self.provenance:
            return "unknown"
        trusts = {item.trust for item in self.provenance}
        if "untrusted" in trusts:
            return "untrusted"
        if "unknown" in trusts:
            return "unknown"
        return "trusted"

    def to_dict(self) -> dict[str, Any]:
        data: dict[str, Any] = {
            "envelope_version": self.envelope_version,
            "crossing_id": self.crossing_id,
            "session_id": self.session_id,
            "agent": self.agent.to_dict(),
            "action": self.action.to_dict(),
            "provenance": [p.to_dict() for p in self.provenance],
            "canonical_hash": self.canonical_hash,
            "ts": self.ts,
        }
        if self.intent is not None:
            data["intent"] = self.intent.to_dict()
        if self.tenant_id != "default":
            data["tenant_id"] = self.tenant_id
        return data


def _canonicalize_params(value: Any) -> Any:
    if isinstance(value, str):
        return canonicalize_unicode(value, allow_newlines=True)
    if isinstance(value, dict):
        return {canonicalize_unicode(str(k)): _canonicalize_params(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_canonicalize_params(item) for item in value]
    return value


def compute_action_hash(
    *,
    envelope_version: str,
    session_id: str,
    agent_id: str,
    action: ActionSpec,
) -> str:
    """Compute the canonical SHA-256 hash used for approval binding and TOCTOU checks."""
    payload = {
        "envelope_version": envelope_version,
        "session_id": session_id,
        "agent_id": agent_id,
        "action": action.to_dict(),
    }
    return hash_canonical(payload)


def compute_approval_context_hash(
    *,
    envelope: ActionEnvelope | None = None,
    canonical_hash: str | None = None,
    provenance: tuple[ProvenanceItem, ...] | list[ProvenanceItem] = (),
    intent: IntentInfo | None = None,
    policy_version: str | None = None,
    authenticated_principal_id: str | None = None,
    effective_principal_id: str | None = None,
    initiating_principal_id: str | None = None,
    delegating_principal_id: str | None = None,
    delegation_grant_id: str | None = None,
    tenant_id: str | None = None,
) -> str:
    """Compute versioned canonical SHA-256 hash of security-relevant approval context.

    Binds the action identity (``canonical_hash``) together with security-relevant
    authorization context: ``provenance``, derived ``max_taint``, declared ``intent``,
    optional ``policy_version``, and (in Phase 4 v2) authenticated/effective/initiating/
    delegating principal and delegation grant bindings.
    """
    if envelope is not None:
        eff_canon = envelope.canonical_hash
        eff_prov = envelope.provenance
        eff_taint = envelope.max_taint
        eff_intent = envelope.intent
    else:
        if not canonical_hash:
            raise EnvelopeError("canonical_hash is required when envelope is not provided")
        eff_canon = canonical_hash
        eff_prov = tuple(provenance)
        trusts = {item.trust for item in eff_prov}
        if not eff_prov:
            eff_taint = "unknown"
        elif "untrusted" in trusts:
            eff_taint = "untrusted"
        elif "unknown" in trusts:
            eff_taint = "unknown"
        else:
            eff_taint = "trusted"
        eff_intent = intent

    eff_tenant = (
        tenant_id
        if tenant_id is not None
        else (envelope.tenant_id if envelope is not None else "default")
    )
    has_identity_binding = any(
        val is not None
        for val in (
            authenticated_principal_id,
            effective_principal_id,
            initiating_principal_id,
            delegating_principal_id,
            delegation_grant_id,
        )
    ) or (eff_tenant != "default")
    if has_identity_binding:
        payload: dict[str, Any] = {
            "approval_context_version": "2",
            "canonical_hash": eff_canon,
            "max_taint": eff_taint,
            "provenance": [p.to_canonical_dict() for p in eff_prov],
            "intent": eff_intent.to_dict() if eff_intent is not None else None,
            "policy_version": policy_version,
            "authenticated_principal_id": authenticated_principal_id,
            "effective_principal_id": effective_principal_id,
            "initiating_principal_id": initiating_principal_id,
            "delegating_principal_id": delegating_principal_id,
            "delegation_grant_id": delegation_grant_id,
        }
        if eff_tenant != "default":
            payload["tenant_id"] = eff_tenant
    else:
        payload = {
            "approval_context_version": "1",
            "canonical_hash": eff_canon,
            "max_taint": eff_taint,
            "provenance": [p.to_dict() for p in eff_prov],
            "intent": eff_intent.to_dict() if eff_intent is not None else None,
            "policy_version": policy_version,
        }
    return hash_canonical(payload)


def build_envelope(
    *,
    tool: str,
    verb: str,
    resource: str,
    params: dict[str, Any] | None = None,
    session_id: str = "default",
    agent_id: str = "default-agent",
    framework: str = "custom",
    model: str = "unknown",
    user_goal: str | None = None,
    declared_by: Literal["human", "agent", "system"] = "agent",
    provenance: list[ProvenanceItem] | tuple[ProvenanceItem, ...] = (),
    idempotency_key: str | None = None,
    crossing_id: str | None = None,
    ts: str | None = None,
    tenant_id: str = "default",
) -> ActionEnvelope:
    """Validate, canonicalize, and hash an incoming tool call into an ActionEnvelope."""
    try:
        clean_tool = canonicalize_unicode(tool).strip().lower()
        clean_verb = canonicalize_unicode(verb).strip().lower()
        clean_session = canonicalize_unicode(session_id).strip()
        clean_agent_id = canonicalize_unicode(agent_id).strip()
        clean_framework = canonicalize_unicode(framework).strip()
        clean_model = canonicalize_unicode(model).strip()
        clean_resource = canonicalize_resource(resource)
        clean_params = _canonicalize_params(params or {})
        clean_idem = (
            canonicalize_unicode(idempotency_key).strip() if idempotency_key is not None else None
        )
    except CanonicalizationError as exc:
        raise EnvelopeError(f"Canonicalization failed: {exc}") from exc

    if not clean_tool:
        raise EnvelopeError("tool must be non-empty")
    if clean_verb not in _VALID_VERBS:
        raise EnvelopeError(f"Invalid verb {clean_verb!r}; expected one of {sorted(_VALID_VERBS)}")
    if not clean_session:
        raise EnvelopeError("session_id must be non-empty")
    if not clean_agent_id:
        raise EnvelopeError("agent_id must be non-empty")
    if not isinstance(clean_params, dict):
        raise EnvelopeError("params must be a JSON object")
    validate_operation_identity(clean_tool, clean_verb, params=clean_params)

    intent_obj: IntentInfo | None = None
    if user_goal is not None:
        if declared_by not in _VALID_DECLARED_BY:
            raise EnvelopeError(f"Invalid declared_by: {declared_by!r}")
        intent_obj = IntentInfo(
            user_goal=canonicalize_unicode(user_goal, allow_newlines=True),
            declared_by=declared_by,
        )

    prov_tuple = tuple(provenance)
    if len(prov_tuple) > 64:
        raise EnvelopeError(f"Provenance item count {len(prov_tuple)} exceeds maximum of 64")
    for item in prov_tuple:
        if item.trust not in _VALID_TRUST:
            raise EnvelopeError(f"Invalid provenance trust: {item.trust!r}")
        if item.origin_type not in _VALID_ORIGIN_TYPES:
            raise EnvelopeError(f"Invalid provenance origin_type: {item.origin_type!r}")
        if len(item.parent_ids) > 16:
            raise EnvelopeError("Provenance item parent_ids exceeds maximum of 16")

    action = ActionSpec(
        tool=clean_tool,
        verb=clean_verb,
        resource=clean_resource,
        params=clean_params,
        idempotency_key=clean_idem,
    )
    envelope_version = "1"
    canonical_hash = compute_action_hash(
        envelope_version=envelope_version,
        session_id=clean_session,
        agent_id=clean_agent_id,
        action=action,
    )

    clean_tenant = canonicalize_unicode(tenant_id).strip() if tenant_id else "default"
    if not clean_tenant:
        raise EnvelopeError("tenant_id must be non-empty")

    return ActionEnvelope(
        envelope_version=envelope_version,
        crossing_id=crossing_id or generate_crossing_id(),
        session_id=clean_session,
        agent=AgentInfo(id=clean_agent_id, framework=clean_framework, model=clean_model),
        action=action,
        canonical_hash=canonical_hash,
        ts=ts or utc_now_iso(),
        intent=intent_obj,
        provenance=prov_tuple,
        tenant_id=clean_tenant,
    )
