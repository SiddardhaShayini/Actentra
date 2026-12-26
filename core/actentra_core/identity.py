"""Explicit identity, trust boundaries, and authority model for Actentra (Phase 1).

Provides a strict separation between:
- claimed identity: untrusted caller-supplied metadata (e.g. agent_id in payload or headers)
- authenticated identity: verified transport/credential principal (cryptographic signatures,
  bearer tokens, or local process)
- delegated identity: explicitly authorized, cryptographically and registry-bound authority
  from a parent principal
- effective execution principal: the verified, authorized identity under which the operation
  actually runs
"""

from __future__ import annotations

import base64
import fnmatch
import hashlib
import hmac
import json
import threading
import time
import uuid
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from enum import StrEnum
from typing import Any

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.hazmat.primitives.asymmetric.rsa import RSAPublicKey
from cryptography.hazmat.primitives.serialization import (
    load_pem_private_key,
    load_pem_public_key,
)
from cryptography.x509.oid import NameOID

from actentra_core.canonicalize import (
    CanonicalizationError,
    canonicalize_json,
    canonicalize_unicode,
    match_resource_pattern,
)

DEFAULT_TENANT_ID = "default"


def normalize_tenant_id(tenant_id: str | None) -> str:
    """Normalize a tenant identifier; raises IdentitySecurityError if blank."""
    if tenant_id is None:
        return DEFAULT_TENANT_ID
    clean = canonicalize_unicode(str(tenant_id)).strip()
    if not clean:
        raise IdentitySecurityError("tenant_id cannot be empty")
    return clean


class EnterpriseRole(StrEnum):
    """Minimal enterprise RBAC roles with explicit, non-overlapping responsibilities."""

    ORG_ADMIN = "org_admin"
    SECURITY_ADMIN = "security_admin"
    POLICY_ADMIN = "policy_admin"
    OPERATOR = "operator"
    AUDITOR = "auditor"
    DEVELOPER = "developer"
    READ_ONLY = "read_only"


ADMIN_ONLY_ROLES: frozenset[EnterpriseRole] = frozenset(
    {
        EnterpriseRole.ORG_ADMIN,
        EnterpriseRole.SECURITY_ADMIN,
        EnterpriseRole.POLICY_ADMIN,
        EnterpriseRole.AUDITOR,
    }
)

_OPERATOR_CAPABLE_ROLES: frozenset[str] = frozenset(
    {
        EnterpriseRole.ORG_ADMIN.value,
        EnterpriseRole.SECURITY_ADMIN.value,
        EnterpriseRole.OPERATOR.value,
    }
)

ROLE_PERMISSIONS: dict[EnterpriseRole, frozenset[str]] = {
    EnterpriseRole.ORG_ADMIN: frozenset(
        {
            "tenants:manage",
            "tenants:read",
            "roles:assign",
            "roles:revoke",
            "roles:read",
            "principals:manage",
            "sessions:read",
            "sessions:revoke",
            "admin:audit:read",
        }
    ),
    EnterpriseRole.SECURITY_ADMIN: frozenset(
        {
            "system:freeze",
            "system:unfreeze",
            "credentials:revoke",
            "keys:rotate",
            "policies:approve",
            "policies:activate",
            "policies:rollback",
            "policies:retire",
            "policies:read",
            "approvals:revoke",
            "approvals:read",
            "crossings:read",
            "audit:verify",
            "roles:read",
            "admin:audit:read",
        }
    ),
    EnterpriseRole.POLICY_ADMIN: frozenset(
        {
            "policies:read",
            "policies:write",
            "policies:lint",
            "policies:canary",
            "policies:submit",
        }
    ),
    EnterpriseRole.OPERATOR: frozenset(
        {
            "crossings:read",
            "crossings:execute",
            "crossings:approve",
            "approvals:read",
            "approvals:write",
            "leases:read",
            "leases:acquire",
            "leases:release",
            "handoffs:read",
            "handoffs:create",
            "handoffs:advance",
            "handoffs:verify",
            "system:metrics",
            "operator:access",
        }
    ),
    EnterpriseRole.AUDITOR: frozenset(
        {
            "receipts:read",
            "receipts:read_all",
            "audit:verify",
            "audit:export",
            "policies:read",
            "approvals:read",
            "crossings:read",
            "sessions:read",
            "leases:read",
            "observations:read",
            "evidence:read",
            "trace:read",
            "admin:audit:read",
        }
    ),
    EnterpriseRole.DEVELOPER: frozenset(
        {
            "crossings:submit",
            "crossings:propose",
            "crossings:simulate",
            "crossings:read",
            "policies:read",
            "policies:lint",
            "sessions:create",
            "sessions:read",
        }
    ),
    EnterpriseRole.READ_ONLY: frozenset(
        {
            "system:health",
            "policies:read",
        }
    ),
}


def scopes_for_roles(roles: tuple[str, ...] | list[str]) -> frozenset[str]:
    """Resolve explicit permission scopes granted by a collection of EnterpriseRoles."""
    granted: set[str] = set()
    for r in roles:
        try:
            role_enum = EnterpriseRole(str(r).strip().lower())
        except ValueError:
            continue
        granted.update(ROLE_PERMISSIONS.get(role_enum, frozenset()))
    return frozenset(granted)


class PrincipalType(StrEnum):
    """Authority tier of the calling principal."""

    LOCAL_PROCESS = "local_process"
    AUTHENTICATED_OPERATOR = "authenticated_operator"
    AUTHENTICATED_AGENT = "authenticated_agent"
    UNAUTHENTICATED_CALLER = "unauthenticated_caller"
    DELEGATED_AGENT = "delegated_agent"
    HUMAN_APPROVER = "human_approver"
    HUMAN_OPERATOR = "human_operator"
    SERVICE = "service"
    APPLICATION = "application"
    BROKER = "broker"
    WORKER = "worker"
    EXECUTOR = "executor"


class AuthAssuranceLevel(StrEnum):
    """Assurance tier of the authentication mechanism establishing identity."""

    UNAUTHENTICATED = "unauthenticated"
    LOCAL_DEV_EPHEMERAL = "local_dev_ephemeral"
    BEARER_STATIC = "bearer_static"
    SIGNED_TOKEN = "signed_token"  # noqa: S105
    MTLS_CERTIFICATE = "mtls_certificate"
    OS_IPC_PEER = "os_ipc_peer"


@dataclass(frozen=True, slots=True)
class CredentialMetadata:
    """Bounded, non-secret metadata describing how a principal was authenticated."""

    auth_method: str
    issuer: str
    credential_id: str | None = None
    issued_at: float | None = None
    expires_at: float | None = None
    assurance_level: AuthAssuranceLevel = AuthAssuranceLevel.UNAUTHENTICATED
    session_id: str | None = None
    is_local_dev: bool = False

    def is_valid(
        self,
        *,
        at_time: float | None = None,
        expected_issuer: str | None = None,
    ) -> bool:
        """Return True if credential is within validity bounds and matches expected_issuer."""
        now = at_time if at_time is not None else time.time()
        if self.expires_at is not None and now >= self.expires_at:
            return False
        if self.issued_at is not None and self.issued_at > (now + 60.0):
            return False
        if expected_issuer is not None:
            clean_exp = canonicalize_unicode(expected_issuer).strip().lower()
            clean_iss = canonicalize_unicode(self.issuer).strip().lower()
            if clean_iss != clean_exp:
                return False
        return True

    def to_dict(self) -> dict[str, Any]:
        return {
            "auth_method": self.auth_method,
            "issuer": self.issuer,
            "credential_id": self.credential_id,
            "issued_at": self.issued_at,
            "expires_at": self.expires_at,
            "assurance_level": self.assurance_level.value,
            "session_id": self.session_id,
            "is_local_dev": self.is_local_dev,
        }


class CredentialRevocationRegistry:
    """Thread-safe registry tracking revoked credentials, principals, and sessions."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._revoked_credentials: dict[str, dict[str, Any]] = {}
        self._revoked_principals: dict[str, dict[str, Any]] = {}
        self._revoked_sessions: dict[str, dict[str, Any]] = {}

    def revoke_credential(
        self,
        credential_id: str,
        *,
        reason: str = "manual_revocation",
        revoked_by: str | None = None,
    ) -> None:
        clean = canonicalize_unicode(credential_id).strip()
        if not clean:
            raise IdentitySecurityError("credential_id cannot be empty")
        with self._lock:
            self._revoked_credentials[clean] = {
                "revoked_at": time.time(),
                "reason": reason,
                "revoked_by": revoked_by,
            }

    def revoke_principal(
        self,
        principal_id: str,
        *,
        reason: str = "principal_disabled",
        revoked_by: str | None = None,
    ) -> None:
        clean = canonicalize_unicode(principal_id).strip().lower()
        if not clean:
            raise IdentitySecurityError("principal_id cannot be empty")
        with self._lock:
            self._revoked_principals[clean] = {
                "revoked_at": time.time(),
                "reason": reason,
                "revoked_by": revoked_by,
            }

    def revoke_session(
        self,
        session_id: str,
        *,
        reason: str = "session_terminated",
        revoked_by: str | None = None,
    ) -> None:
        clean = canonicalize_unicode(session_id).strip()
        if not clean:
            raise IdentitySecurityError("session_id cannot be empty")
        with self._lock:
            self._revoked_sessions[clean] = {
                "revoked_at": time.time(),
                "reason": reason,
                "revoked_by": revoked_by,
            }

    def is_revoked(
        self,
        *,
        credential_id: str | None = None,
        principal_id: str | None = None,
        session_id: str | None = None,
    ) -> bool:
        with self._lock:
            if credential_id and credential_id.strip() in self._revoked_credentials:
                return True
            if principal_id and principal_id.strip().lower() in self._revoked_principals:
                return True
            if session_id and session_id.strip() in self._revoked_sessions:
                return True
        return False

    def is_caller_revoked(self, ctx: CallerContext) -> bool:
        cred_id = ctx.credential.credential_id if ctx.credential else None
        sess_id = ctx.session_id or (ctx.credential.session_id if ctx.credential else None)
        return self.is_revoked(
            credential_id=cred_id,
            principal_id=ctx.authenticated_identity,
            session_id=sess_id,
        )

    def clear(self) -> None:
        with self._lock:
            self._revoked_credentials.clear()
            self._revoked_principals.clear()
            self._revoked_sessions.clear()


_DEFAULT_REVOCATION_REGISTRY = CredentialRevocationRegistry()


def get_default_revocation_registry() -> CredentialRevocationRegistry:
    return _DEFAULT_REVOCATION_REGISTRY


def reset_default_revocation_registry() -> None:
    _DEFAULT_REVOCATION_REGISTRY.clear()


_RESERVED_SYSTEM_IDENTIFIERS = frozenset(
    {"system", "kernel", "admin", "root", "actentra_internal", "policy_kernel"}
)

DEFAULT_OPERATOR_SCOPES: tuple[str, ...] = ("*",)
DEFAULT_APPROVER_SCOPES: tuple[str, ...] = ("crossings:read", "crossings:approve", "receipts:read")
DEFAULT_AGENT_SCOPES: tuple[str, ...] = (
    "crossings:propose",
    "crossings:execute",
    "crossings:claim",
    "crossings:outcome",
    "crossings:read",
    "handoffs:create",
    "handoffs:advance",
    "handoffs:verify",
    "leases:acquire",
    "leases:release",
)
DEFAULT_LOOPBACK_SCOPES: tuple[str, ...] = (
    "crossings:propose",
    "crossings:read",
    "receipts:read",
    "policies:read",
    "sessions:read",
    "leases:read",
    "handoffs:read",
    "evidence:read",
)
DEFAULT_UNSAFE_DEV_LOOPBACK_SCOPES: tuple[str, ...] = (
    *DEFAULT_LOOPBACK_SCOPES,
    "crossings:approve",
    "crossings:execute",
    "crossings:claim",
    "crossings:outcome",
    "handoffs:create",
    "handoffs:advance",
    "handoffs:verify",
    "leases:acquire",
    "leases:release",
)


class IdentitySecurityError(PermissionError):
    """Raised when an unauthenticated caller attempts to claim reserved or elevated identity."""


@dataclass(frozen=True, slots=True)
class DelegationGrant:
    """Explicitly authorized, cryptographically verifiable delegation of authority."""

    grant_id: str
    delegator_id: str
    delegatee_id: str
    allowed_agents: tuple[str, ...]
    scopes: tuple[str, ...]
    parent_grant_id: str | None = None
    revoked: bool = False
    expires_at: float | None = None
    issued_at: float | None = None
    issuer: str | None = None
    version: int = 1
    audience: str | None = None
    depth: int = 0
    max_depth: int = 1
    nonce: str | None = None
    signature: str | None = None
    revoked_at: float | None = None
    revoked_by: str | None = None
    revocation_reason: str | None = None
    allowed_tools: tuple[str, ...] = ("*",)
    allowed_verbs: tuple[str, ...] = ("*",)
    allowed_resources: tuple[str, ...] = ("*",)
    allow_subdelegation: bool | None = None
    original_principal_id: str | None = None
    policy_constraints: dict[str, Any] | None = None
    tenant_id: str = DEFAULT_TENANT_ID
    cross_tenant_allowed: bool = False

    @property
    def can_subdelegate(self) -> bool:
        """Whether this grant explicitly permits creating child delegations."""
        if self.allow_subdelegation is not None:
            return self.allow_subdelegation and self.depth < self.max_depth
        return self.depth < self.max_depth

    def is_valid(
        self,
        at_time: float | None = None,
        expected_audience: str | None = None,
    ) -> bool:
        """Check whether grant is active, not revoked, not expired, and matches audience/depth."""
        if self.revoked:
            return False
        now = at_time if at_time is not None else time.time()
        if self.expires_at is not None and now > self.expires_at:
            return False
        if self.issued_at is not None and self.issued_at > (now + 60.0):
            return False  # Clock skew protection against future-dated grants
        if expected_audience is not None and self.audience is not None:
            clean_expected = canonicalize_unicode(expected_audience).strip().lower()
            clean_aud = canonicalize_unicode(self.audience).strip().lower()
            if clean_aud != clean_expected:
                return False
        return self.depth <= self.max_depth

    def has_scope(self, scope: str) -> bool:
        """Check whether grant permits the specified permission scope."""
        if "*" in self.scopes:
            return True
        if scope in self.scopes:
            return True
        if ":" in scope:
            prefix = scope.split(":", 1)[0]
            if f"{prefix}:*" in self.scopes:
                return True
        return False

    def is_agent_allowed(self, agent_id: str) -> bool:
        """Validate if this grant permits asserting the specified agent_id."""
        clean = canonicalize_unicode(agent_id).strip().lower()
        if not clean:
            return False
        if "*" in self.allowed_agents:
            return True
        return clean in (a.lower() for a in self.allowed_agents)

    def is_tool_allowed(self, tool: str) -> bool:
        """Check whether grant permits the specified tool."""
        clean = canonicalize_unicode(tool).strip().lower()
        if not clean:
            return False
        return any(fnmatch.fnmatchcase(clean, pat.strip().lower()) for pat in self.allowed_tools)

    def is_verb_allowed(self, verb: str) -> bool:
        """Check whether grant permits the specified action verb."""
        clean = canonicalize_unicode(verb).strip().lower()
        if not clean:
            return False
        return "*" in self.allowed_verbs or clean in (v.strip().lower() for v in self.allowed_verbs)

    def is_resource_allowed(self, resource: str) -> bool:
        """Check whether grant permits the specified resource or narrower resource pattern."""
        clean_res = canonicalize_unicode(resource).strip()
        for pat in self.allowed_resources:
            clean_pat = canonicalize_unicode(pat).strip()
            if clean_pat == "*":
                return True
            if clean_pat == clean_res:
                return True
            # When validating a child resource pattern (e.g. during sub-delegation),
            # strip trailing wildcard segments to test prefix containment against parent.
            probe = clean_res
            if probe.endswith("/**"):
                probe = probe[:-3] or "/"
            elif probe.endswith("/*"):
                probe = probe[:-2] or "/"
            if "*" in probe or "?" in probe:
                continue
            try:
                if match_resource_pattern(clean_pat, probe):
                    return True
            except CanonicalizationError:
                continue
        return False

    def is_action_allowed(self, *, tool: str, verb: str, resource: str) -> bool:
        """Check whether tool, verb, and resource are all permitted by this grant."""
        return (
            self.is_tool_allowed(tool)
            and self.is_verb_allowed(verb)
            and self.is_resource_allowed(resource)
        )

    def payload_bytes(self) -> bytes:
        """Deterministic canonical bytes representation for Ed25519 signature verification."""
        data: dict[str, Any] = {
            "grant_id": self.grant_id,
            "delegator_id": self.delegator_id,
            "delegatee_id": self.delegatee_id,
            "allowed_agents": sorted(list(self.allowed_agents)),
            "scopes": sorted(list(self.scopes)),
            "parent_grant_id": self.parent_grant_id,
            "expires_at": self.expires_at,
            "issued_at": self.issued_at,
            "issuer": self.issuer,
            "version": self.version,
            "audience": self.audience,
            "depth": self.depth,
            "max_depth": self.max_depth,
            "nonce": self.nonce,
        }
        if (
            self.version >= 2
            or self.allowed_tools != ("*",)
            or self.allowed_verbs != ("*",)
            or self.allowed_resources != ("*",)
            or self.allow_subdelegation is not None
            or self.original_principal_id is not None
            or self.policy_constraints is not None
        ):
            data["allowed_tools"] = sorted(list(self.allowed_tools))
            data["allowed_verbs"] = sorted(list(self.allowed_verbs))
            data["allowed_resources"] = sorted(list(self.allowed_resources))
            data["allow_subdelegation"] = self.allow_subdelegation
            data["original_principal_id"] = self.original_principal_id
            data["policy_constraints"] = self.policy_constraints
        if self.tenant_id != DEFAULT_TENANT_ID or self.cross_tenant_allowed:
            data["tenant_id"] = self.tenant_id
            data["cross_tenant_allowed"] = self.cross_tenant_allowed
        return canonicalize_json(data).encode("utf-8")

    def verify_signature(self, pubkey_pem: bytes) -> tuple[bool, str]:
        """Verify the cryptographic Ed25519 signature of this grant."""
        if not self.signature:
            return False, "Delegation grant is unsigned"
        try:
            loaded_pub = load_pem_public_key(pubkey_pem)
        except Exception as exc:
            return False, f"Failed to load Ed25519 public key: {exc}"
        if not isinstance(loaded_pub, Ed25519PublicKey):
            return False, "Public key must be Ed25519"
        try:
            sig_bytes = base64.b64decode(self.signature)
            loaded_pub.verify(sig_bytes, self.payload_bytes())
        except (InvalidSignature, ValueError) as exc:
            return False, f"Cryptographic signature invalid: {exc}"
        return True, "Signature valid"

    def to_dict(self) -> dict[str, Any]:
        return {
            "grant_id": self.grant_id,
            "delegator_id": self.delegator_id,
            "delegatee_id": self.delegatee_id,
            "allowed_agents": list(self.allowed_agents),
            "scopes": list(self.scopes),
            "parent_grant_id": self.parent_grant_id,
            "revoked": self.revoked,
            "expires_at": self.expires_at,
            "issued_at": self.issued_at,
            "issuer": self.issuer,
            "version": self.version,
            "audience": self.audience,
            "depth": self.depth,
            "max_depth": self.max_depth,
            "nonce": self.nonce,
            "signature": self.signature,
            "revoked_at": self.revoked_at,
            "revoked_by": self.revoked_by,
            "revocation_reason": self.revocation_reason,
            "allowed_tools": list(self.allowed_tools),
            "allowed_verbs": list(self.allowed_verbs),
            "allowed_resources": list(self.allowed_resources),
            "allow_subdelegation": self.allow_subdelegation,
            "original_principal_id": self.original_principal_id,
            "policy_constraints": self.policy_constraints,
            "tenant_id": self.tenant_id,
            "cross_tenant_allowed": self.cross_tenant_allowed,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> DelegationGrant:
        raw_allowed = data.get("allowed_agents", ())
        allowed_tuple = (
            tuple(str(a) for a in raw_allowed) if isinstance(raw_allowed, (list, tuple)) else ()
        )
        raw_scopes = data.get("scopes", ())
        scopes_tuple = (
            tuple(str(s) for s in raw_scopes) if isinstance(raw_scopes, (list, tuple)) else ()
        )
        raw_tools = data.get("allowed_tools")
        tools_tuple = (
            tuple(str(t) for t in raw_tools)
            if isinstance(raw_tools, (list, tuple))
            else ("*",)
        )
        raw_verbs = data.get("allowed_verbs")
        verbs_tuple = (
            tuple(str(v) for v in raw_verbs)
            if isinstance(raw_verbs, (list, tuple))
            else ("*",)
        )
        raw_resources = data.get("allowed_resources")
        resources_tuple = (
            tuple(str(r) for r in raw_resources)
            if isinstance(raw_resources, (list, tuple))
            else ("*",)
        )
        raw_sub = data.get("allow_subdelegation")
        raw_constraints = data.get("policy_constraints")
        return cls(
            grant_id=str(data["grant_id"]),
            delegator_id=str(data["delegator_id"]),
            delegatee_id=str(data["delegatee_id"]),
            allowed_agents=allowed_tuple,
            scopes=scopes_tuple,
            parent_grant_id=str(data["parent_grant_id"])
            if data.get("parent_grant_id") is not None
            else None,
            revoked=bool(data.get("revoked", False)),
            expires_at=float(data["expires_at"]) if data.get("expires_at") is not None else None,
            issued_at=float(data["issued_at"]) if data.get("issued_at") is not None else None,
            issuer=str(data["issuer"]) if data.get("issuer") is not None else None,
            version=int(data.get("version", 1)),
            audience=str(data["audience"]) if data.get("audience") is not None else None,
            depth=int(data.get("depth", 0)),
            max_depth=int(data.get("max_depth", 1)),
            nonce=str(data["nonce"]) if data.get("nonce") is not None else None,
            signature=str(data["signature"]) if data.get("signature") is not None else None,
            revoked_at=float(data["revoked_at"]) if data.get("revoked_at") is not None else None,
            revoked_by=str(data["revoked_by"]) if data.get("revoked_by") is not None else None,
            revocation_reason=str(data["revocation_reason"])
            if data.get("revocation_reason") is not None
            else None,
            allowed_tools=tools_tuple,
            allowed_verbs=verbs_tuple,
            allowed_resources=resources_tuple,
            allow_subdelegation=bool(raw_sub) if raw_sub is not None else None,
            original_principal_id=str(data["original_principal_id"])
            if data.get("original_principal_id") is not None
            else None,
            policy_constraints=dict(raw_constraints)
            if isinstance(raw_constraints, dict)
            else None,
            tenant_id=normalize_tenant_id(data.get("tenant_id")),
            cross_tenant_allowed=bool(data.get("cross_tenant_allowed", False)),
        )


class DelegationRegistry:
    """Thread-safe registry managing delegation grants, lifecycle, and strict principal binding."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._grants: dict[str, DelegationGrant] = {}

    def register_grant(
        self,
        *,
        delegator: CallerContext,
        delegatee_id: str,
        allowed_agents: tuple[str, ...] | list[str],
        scopes: tuple[str, ...] | list[str],
        grant_id: str | None = None,
        ttl_seconds: float | None = None,
        audience: str | None = None,
        max_depth: int = 1,
        nonce: str | None = None,
        signature: str | None = None,
        issuer: str | None = None,
        allowed_tools: tuple[str, ...] | list[str] = ("*",),
        allowed_verbs: tuple[str, ...] | list[str] = ("*",),
        allowed_resources: tuple[str, ...] | list[str] = ("*",),
        allow_subdelegation: bool | None = None,
        policy_constraints: dict[str, Any] | None = None,
        tenant_id: str | None = None,
        cross_tenant_allowed: bool = False,
    ) -> DelegationGrant:
        """Register a new delegation grant from an authenticated delegator."""
        if not delegator.authenticated:
            raise IdentitySecurityError("Unauthenticated caller cannot delegate authority")

        clean_delegatee = canonicalize_unicode(delegatee_id).strip().lower()
        if not clean_delegatee:
            raise IdentitySecurityError("Delegatee identifier cannot be empty")
        if clean_delegatee in _RESERVED_SYSTEM_IDENTIFIERS:
            raise IdentitySecurityError(
                f"Cannot delegate to reserved system identifier '{delegatee_id}'"
            )
        clean_delegator_id = canonicalize_unicode(delegator.principal_id).strip().lower()
        if clean_delegatee == clean_delegator_id:
            raise IdentitySecurityError("Self-delegation is not permitted")

        # Scopes attenuation check: Child cannot receive scopes delegator does not possess
        scopes_tuple = tuple(scopes)
        for s in scopes_tuple:
            if not delegator.has_scope(s):
                raise IdentitySecurityError(
                    f"Delegation scope violation: delegator '{delegator.principal_id}' "
                    f"lacks scope '{s}' and cannot delegate it"
                )

        # Agent authority check: Child cannot represent agents delegator cannot represent
        agents_tuple = tuple(allowed_agents)
        for a in agents_tuple:
            if not delegator.is_agent_allowed(a):
                raise IdentitySecurityError(
                    f"Delegation agent violation: delegator '{delegator.principal_id}' "
                    f"is not authorized for agent '{a}' and cannot delegate it"
                )

        if ttl_seconds is not None and ttl_seconds <= 0:
            raise IdentitySecurityError("Delegation grant ttl_seconds must be positive")
        now = time.time()
        expires_at = (now + ttl_seconds) if ttl_seconds is not None else None

        tools_tuple = tuple(allowed_tools)
        verbs_tuple = tuple(allowed_verbs)
        resources_tuple = tuple(allowed_resources)
        original_pid = delegator.original_initiating_principal_id

        # Nested delegation tracking, attenuation, subdelegation, and cycle limits
        depth = 1
        parent_grant_id = None
        if delegator.delegation_grant_id is not None or delegator.delegated_by is not None:
            # The delegator is acting under a delegation grant
            parent_grant = (
                self.get_grant(delegator.delegation_grant_id)
                if delegator.delegation_grant_id
                else self.find_active_grant(
                    delegator_id=delegator.delegated_by or "",
                    delegatee_id=delegator.principal_id,
                )
            )
            if parent_grant is None or not parent_grant.is_valid(at_time=now):
                raise IdentitySecurityError("Parent delegation grant is invalid or revoked")
            if parent_grant.allow_subdelegation is False:
                raise IdentitySecurityError(
                    f"Delegation grant '{parent_grant.grant_id}' does not allow sub-delegation"
                )
            if parent_grant.depth >= parent_grant.max_depth:
                raise IdentitySecurityError(
                    f"Delegation depth limit exceeded: depth {parent_grant.depth} "
                    f"reaches or exceeds max_depth {parent_grant.max_depth}"
                )
            # Cycle check: delegatee must not already appear as an ancestor in the chain
            visited_ids: set[str] = set()
            anc: DelegationGrant | None = parent_grant
            while anc is not None:
                if anc.grant_id in visited_ids:
                    raise IdentitySecurityError("Delegation cycle detected in parent chain")
                visited_ids.add(anc.grant_id)
                if anc.delegator_id.lower() == clean_delegatee:
                    raise IdentitySecurityError(
                        f"Delegation cycle detected: '{clean_delegatee}' is already an ancestor"
                    )
                anc = self.get_grant(anc.parent_grant_id) if anc.parent_grant_id else None

            depth = parent_grant.depth + 1
            max_depth = min(max_depth, parent_grant.max_depth)
            parent_grant_id = parent_grant.grant_id
            original_pid = parent_grant.original_principal_id or parent_grant.delegator_id
            if parent_grant.expires_at is not None:
                expires_at = (
                    min(expires_at, parent_grant.expires_at)
                    if expires_at is not None
                    else parent_grant.expires_at
                )
            for s in scopes_tuple:
                if not parent_grant.has_scope(s):
                    raise IdentitySecurityError(
                        f"Delegation scope violation: child '{clean_delegatee}' has scope '{s}' "
                        f"which exceeds parent grant '{parent_grant.grant_id}'"
                    )
            for a in agents_tuple:
                if not parent_grant.is_agent_allowed(a):
                    raise IdentitySecurityError(
                        f"Delegation agent violation: child '{clean_delegatee}' has "
                        f"allowed agent '{a}' which exceeds parent grant '{parent_grant.grant_id}'"
                    )
            if "*" not in parent_grant.allowed_tools:
                for t in tools_tuple:
                    if t == "*" or not parent_grant.is_tool_allowed(t):
                        raise IdentitySecurityError(
                            f"Delegation tool violation: tool '{t}' exceeds parent grant"
                        )
            if "*" not in parent_grant.allowed_verbs:
                for v in verbs_tuple:
                    if v == "*" or not parent_grant.is_verb_allowed(v):
                        raise IdentitySecurityError(
                            f"Delegation verb violation: verb '{v}' exceeds parent grant"
                        )
            if "*" not in parent_grant.allowed_resources:
                for r in resources_tuple:
                    if r == "*" or not parent_grant.is_resource_allowed(r):
                        raise IdentitySecurityError(
                            f"Delegation resource violation: resource '{r}' exceeds parent grant"
                        )

        grant_tenant = normalize_tenant_id(
            tenant_id if tenant_id is not None else delegator.tenant_id
        )
        if grant_tenant != delegator.tenant_id and not (
            cross_tenant_allowed and delegator.is_platform_admin
        ):
            raise IdentitySecurityError(
                f"Cross-tenant delegation denied: delegator in '{delegator.tenant_id}' "
                f"cannot delegate for tenant '{grant_tenant}'"
            )

        gid = grant_id or f"grant-{uuid.uuid4().hex[:12]}"
        grant_nonce = nonce or uuid.uuid4().hex
        grant_issuer = issuer or canonicalize_unicode(delegator.principal_id).strip()

        grant = DelegationGrant(
            grant_id=gid,
            delegator_id=canonicalize_unicode(delegator.principal_id).strip(),
            delegatee_id=clean_delegatee,
            allowed_agents=agents_tuple,
            scopes=scopes_tuple,
            parent_grant_id=parent_grant_id,
            revoked=False,
            expires_at=expires_at,
            issued_at=now,
            issuer=grant_issuer,
            version=1,
            audience=canonicalize_unicode(audience).strip() if audience else None,
            depth=depth,
            max_depth=max_depth,
            nonce=grant_nonce,
            signature=signature,
            allowed_tools=tools_tuple,
            tenant_id=grant_tenant,
            cross_tenant_allowed=cross_tenant_allowed,
            allowed_verbs=verbs_tuple,
            allowed_resources=resources_tuple,
            allow_subdelegation=allow_subdelegation,
            original_principal_id=original_pid,
            policy_constraints=dict(policy_constraints) if policy_constraints else None,
        )

        with self._lock:
            self._grants[gid] = grant
        return grant

    def register_grant_direct(self, grant: DelegationGrant) -> None:
        """Directly insert a validated grant (used for server config pre-population)."""
        with self._lock:
            self._grants[grant.grant_id] = grant

    def validate_grant_binding(
        self,
        grant: DelegationGrant | str,
        *,
        authenticated_delegatee_id: str,
        authenticated_delegator_id: str | None = None,
        required_scopes: tuple[str, ...] | list[str] | None = None,
        required_agent: str | None = None,
        required_tool: str | None = None,
        required_verb: str | None = None,
        required_resource: str | None = None,
        expected_tenant_id: str | None = None,
        audience: str | None = None,
        at_time: float | None = None,
        _visited_grants: set[str] | None = None,
    ) -> DelegationGrant:
        """Validate that a grant strictly binds to the authenticated principals and is active.

        Enforces:
        - grant.delegator_id == authenticated_delegator.id (if specified)
        - grant.delegatee_id == authenticated_delegatee.id
        - Grant is unrevoked, unexpired, and within depth limits
        - All parent grants in the delegation chain are valid and unrevoked
        """
        now = at_time if at_time is not None else time.time()
        resolved_grant: DelegationGrant
        with self._lock:
            if isinstance(grant, str):
                g = self._grants.get(grant)
                if g is None:
                    raise IdentitySecurityError(f"Delegation grant '{grant}' not found")
                resolved_grant = g
            else:
                resolved_grant = grant

        visited = set(_visited_grants) if _visited_grants is not None else set()
        if resolved_grant.grant_id in visited:
            raise IdentitySecurityError(
                f"Delegation cycle detected at grant '{resolved_grant.grant_id}'"
            )
        visited.add(resolved_grant.grant_id)

        # 1. Check revocation
        if resolved_grant.revoked:
            raise IdentitySecurityError(
                f"Delegation grant from '{resolved_grant.delegator_id}' to "
                f"'{resolved_grant.delegatee_id}' is invalid or revoked"
            )

        # 2. Check expiration
        if resolved_grant.expires_at is not None and now > resolved_grant.expires_at:
            raise IdentitySecurityError(
                f"Delegation grant from '{resolved_grant.delegator_id}' to "
                f"'{resolved_grant.delegatee_id}' is invalid or revoked"
            )

        # 3. Check audience
        if audience is not None and resolved_grant.audience is not None:
            clean_expected = canonicalize_unicode(audience).strip().lower()
            clean_aud = canonicalize_unicode(resolved_grant.audience).strip().lower()
            if clean_aud != clean_expected:
                raise IdentitySecurityError(
                    f"Delegation grant '{resolved_grant.grant_id}' audience mismatch: "
                    f"expected '{audience}', got '{resolved_grant.audience}'"
                )

        # 4. Check general validity (clock skew, depth)
        if not resolved_grant.is_valid(at_time=now, expected_audience=audience):
            raise IdentitySecurityError(
                f"Delegation grant '{resolved_grant.grant_id}' is invalid or expired"
            )

        # 4b. Tenant boundary check: delegation cannot cross tenant boundaries by default
        if expected_tenant_id is not None:
            clean_expected_tenant = normalize_tenant_id(expected_tenant_id)
            if (
                resolved_grant.tenant_id != clean_expected_tenant
                and not resolved_grant.cross_tenant_allowed
            ):
                raise IdentitySecurityError(
                    f"Cross-tenant delegation denied: grant '{resolved_grant.grant_id}' "
                    f"is scoped to tenant '{resolved_grant.tenant_id}', "
                    f"cannot be used in tenant '{clean_expected_tenant}'"
                )

        # 5. Strict delegatee binding: The authenticated caller MUST be the intended delegatee
        clean_auth_del = canonicalize_unicode(authenticated_delegatee_id).strip().lower()
        if resolved_grant.delegatee_id.lower() != clean_auth_del:
            raise IdentitySecurityError(
                f"Grant binding violation: grant '{resolved_grant.grant_id}' was issued to "
                f"delegatee '{resolved_grant.delegatee_id}', "
                f"but presented by '{authenticated_delegatee_id}'"
            )

        # 6. Strict delegator binding: If delegator is claimed, it MUST match the grant
        if authenticated_delegator_id is not None:
            clean_claimed_parent = canonicalize_unicode(authenticated_delegator_id).strip().lower()
            if resolved_grant.delegator_id.lower() != clean_claimed_parent:
                raise IdentitySecurityError(
                    f"Grant binding violation: grant '{resolved_grant.grant_id}' was issued by "
                    f"delegator '{resolved_grant.delegator_id}', but caller asserted "
                    f"delegator '{authenticated_delegator_id}'"
                )

        # 6. Check required scopes if specified
        if required_scopes:
            for sc in required_scopes:
                if not resolved_grant.has_scope(sc):
                    raise IdentitySecurityError(
                        f"Delegation scope violation: grant '{resolved_grant.grant_id}' "
                        f"lacks scope '{sc}'"
                    )

        # 7. Check required agent if specified
        if required_agent and not resolved_grant.is_agent_allowed(required_agent):
            raise IdentitySecurityError(
                f"Delegation agent violation: grant '{resolved_grant.grant_id}' "
                f"does not allow agent '{required_agent}'"
            )

        # 7b. Check required tool / verb / resource if specified
        if required_tool and not resolved_grant.is_tool_allowed(required_tool):
            raise IdentitySecurityError(
                f"Delegation tool violation: grant '{resolved_grant.grant_id}' "
                f"does not allow tool '{required_tool}'"
            )
        if required_verb and not resolved_grant.is_verb_allowed(required_verb):
            raise IdentitySecurityError(
                f"Delegation verb violation: grant '{resolved_grant.grant_id}' "
                f"does not allow verb '{required_verb}'"
            )
        if required_resource and not resolved_grant.is_resource_allowed(required_resource):
            raise IdentitySecurityError(
                f"Delegation resource violation: grant '{resolved_grant.grant_id}' "
                f"does not allow resource '{required_resource}'"
            )

        # 8. Recursive parent chain validation for nested delegations
        if resolved_grant.parent_grant_id:
            if resolved_grant.parent_grant_id in visited:
                raise IdentitySecurityError(
                    f"Delegation cycle detected: '{resolved_grant.parent_grant_id}' "
                    "already visited"
                )
            with self._lock:
                parent = self._grants.get(resolved_grant.parent_grant_id)
            if parent is None or not parent.is_valid(at_time=now):
                raise IdentitySecurityError(
                    f"Delegation chain broken: parent grant '{resolved_grant.parent_grant_id}' "
                    f"is invalid or revoked"
                )
            if parent.revoked:
                raise IdentitySecurityError(
                    f"Delegation chain broken: parent grant '{resolved_grant.parent_grant_id}' "
                    f"has been revoked"
                )
            if parent.allow_subdelegation is False:
                raise IdentitySecurityError(
                    f"Delegation chain invalid: parent grant '{parent.grant_id}' "
                    "prohibits sub-delegation"
                )
            # Recursively validate parent grant binding up the chain
            self.validate_grant_binding(
                parent,
                authenticated_delegatee_id=parent.delegatee_id,
                at_time=now,
                _visited_grants=visited,
            )

        return resolved_grant

    def revoke_grant(
        self,
        grant_id: str,
        revoker: CallerContext,
        reason: str = "manual_revocation",
    ) -> bool:
        """Revoke an active delegation grant and recursively cascade revocation down the chain."""
        if not revoker.authenticated:
            raise IdentitySecurityError("Unauthenticated caller cannot revoke delegation")

        now = time.time()
        with self._lock:
            grant = self._grants.get(grant_id)
            if grant is None:
                return False

            clean_revoker = canonicalize_unicode(revoker.principal_id).strip().lower()
            clean_delegator = canonicalize_unicode(grant.delegator_id).strip().lower()

            # Check if revoker is delegator, trusted operator, or an upstream ancestor
            is_authorized = revoker.is_trusted_operator or clean_revoker == clean_delegator
            if not is_authorized:
                # Walk up parent chain to check if revoker is an ancestor delegator
                curr = grant
                while curr.parent_grant_id:
                    parent = self._grants.get(curr.parent_grant_id)
                    if parent is None:
                        break
                    if parent.delegator_id.lower() == clean_revoker:
                        is_authorized = True
                        break
                    curr = parent

            if not is_authorized:
                raise IdentitySecurityError(
                    f"Principal '{revoker.principal_id}' is not authorized to "
                    f"revoke grant '{grant_id}' issued by '{grant.delegator_id}'"
                )

            # Revoke target grant
            self._grants[grant_id] = DelegationGrant(
                grant_id=grant.grant_id,
                delegator_id=grant.delegator_id,
                delegatee_id=grant.delegatee_id,
                allowed_agents=grant.allowed_agents,
                scopes=grant.scopes,
                parent_grant_id=grant.parent_grant_id,
                revoked=True,
                expires_at=grant.expires_at,
                issued_at=grant.issued_at,
                issuer=grant.issuer,
                version=grant.version,
                audience=grant.audience,
                depth=grant.depth,
                max_depth=grant.max_depth,
                nonce=grant.nonce,
                signature=grant.signature,
                revoked_at=now,
                revoked_by=revoker.principal_id,
                revocation_reason=reason,
            )

            # Cascading revocation: revoke all child grants recursively
            self._cascade_revocation_under_lock(grant_id, revoker_id=revoker.principal_id, now=now)
            return True

    def _cascade_revocation_under_lock(
        self,
        parent_id: str,
        revoker_id: str,
        now: float,
        _visited: set[str] | None = None,
    ) -> None:
        """Revoke all descendants of parent_id under existing lock."""
        visited = _visited if _visited is not None else {parent_id}
        to_revoke: list[str] = [
            gid
            for gid, g in self._grants.items()
            if g.parent_grant_id == parent_id and not g.revoked and gid not in visited
        ]
        for child_id in to_revoke:
            visited.add(child_id)
            child = self._grants[child_id]
            self._grants[child_id] = DelegationGrant(
                grant_id=child.grant_id,
                delegator_id=child.delegator_id,
                delegatee_id=child.delegatee_id,
                allowed_agents=child.allowed_agents,
                scopes=child.scopes,
                parent_grant_id=child.parent_grant_id,
                revoked=True,
                expires_at=child.expires_at,
                issued_at=child.issued_at,
                issuer=child.issuer,
                version=child.version,
                audience=child.audience,
                depth=child.depth,
                max_depth=child.max_depth,
                nonce=child.nonce,
                signature=child.signature,
                revoked_at=now,
                revoked_by=revoker_id,
                revocation_reason=f"Cascading revocation from parent grant '{parent_id}'",
                allowed_tools=child.allowed_tools,
                allowed_verbs=child.allowed_verbs,
                allowed_resources=child.allowed_resources,
                allow_subdelegation=child.allow_subdelegation,
                original_principal_id=child.original_principal_id,
                policy_constraints=child.policy_constraints,
            )
            # Recurse down descendants
            self._cascade_revocation_under_lock(
                child_id, revoker_id=revoker_id, now=now, _visited=visited
            )

    def get_grant(self, grant_id: str) -> DelegationGrant | None:
        with self._lock:
            return self._grants.get(grant_id)

    def find_active_grant(
        self,
        *,
        delegator_id: str,
        delegatee_id: str,
        target_agent: str | None = None,
        audience: str | None = None,
        at_time: float | None = None,
    ) -> DelegationGrant | None:
        """Find an active, valid grant matching delegator and delegatee."""
        clean_delegator = canonicalize_unicode(delegator_id).strip().lower()
        clean_delegatee = canonicalize_unicode(delegatee_id).strip().lower()
        clean_target = canonicalize_unicode(target_agent).strip().lower() if target_agent else None
        now = at_time if at_time is not None else time.time()
        with self._lock:
            for grant in self._grants.values():
                if not grant.is_valid(at_time=now, expected_audience=audience):
                    continue
                if grant.delegator_id.lower() != clean_delegator:
                    continue
                if grant.delegatee_id.lower() != clean_delegatee:
                    continue
                if clean_target and not grant.is_agent_allowed(clean_target):
                    continue
                return grant
        return None

    def cleanup_expired_grants(self, at_time: float | None = None) -> int:
        """Remove expired grants from the registry (retention cleanup)."""
        now = at_time if at_time is not None else time.time()
        with self._lock:
            expired_ids = [
                gid
                for gid, g in self._grants.items()
                if g.expires_at is not None and now > g.expires_at
            ]
            for gid in expired_ids:
                del self._grants[gid]
            return len(expired_ids)

    def clear(self) -> None:
        with self._lock:
            self._grants.clear()


_DEFAULT_DELEGATION_REGISTRY = DelegationRegistry()


def get_default_delegation_registry() -> DelegationRegistry:
    return _DEFAULT_DELEGATION_REGISTRY


def reset_default_delegation_registry() -> None:
    _DEFAULT_DELEGATION_REGISTRY.clear()


def issue_signed_delegation_grant(
    *,
    delegator: CallerContext,
    delegatee_id: str,
    allowed_agents: tuple[str, ...] | list[str],
    scopes: tuple[str, ...] | list[str],
    privkey_pem: bytes,
    ttl_seconds: float = 3600.0,
    audience: str | None = None,
    max_depth: int = 1,
    parent_grant: DelegationGrant | None = None,
    grant_id: str | None = None,
    allowed_tools: tuple[str, ...] | list[str] = ("*",),
    allowed_verbs: tuple[str, ...] | list[str] = ("*",),
    allowed_resources: tuple[str, ...] | list[str] = ("*",),
    allow_subdelegation: bool | None = None,
    policy_constraints: dict[str, Any] | None = None,
) -> DelegationGrant:
    """Issue and cryptographically sign an Ed25519 capability delegation grant."""
    if not delegator.authenticated:
        raise IdentitySecurityError("Unauthenticated caller cannot delegate authority")

    clean_delegatee = canonicalize_unicode(delegatee_id).strip().lower()
    if not clean_delegatee:
        raise IdentitySecurityError("Delegatee identifier cannot be empty")
    if clean_delegatee in _RESERVED_SYSTEM_IDENTIFIERS:
        raise IdentitySecurityError(
            f"Cannot delegate to reserved system identifier '{delegatee_id}'"
        )
    if clean_delegatee == canonicalize_unicode(delegator.principal_id).strip().lower():
        raise IdentitySecurityError("Self-delegation is not permitted")
    if ttl_seconds <= 0:
        raise IdentitySecurityError("Delegation ttl_seconds must be positive")

    # Scopes attenuation check: Child cannot receive scopes delegator lacks
    scopes_tuple = tuple(scopes)
    for s in scopes_tuple:
        if not delegator.has_scope(s):
            raise IdentitySecurityError(
                f"Delegation scope violation: delegator '{delegator.principal_id}' "
                f"lacks scope '{s}' and cannot delegate it"
            )

    # Agent authority check: Child cannot represent agents delegator cannot represent
    agents_tuple = tuple(allowed_agents)
    for a in agents_tuple:
        if not delegator.is_agent_allowed(a):
            raise IdentitySecurityError(
                f"Delegation agent violation: delegator '{delegator.principal_id}' "
                f"is not authorized for agent '{a}' and cannot delegate it"
            )

    gid = grant_id or f"grant-{uuid.uuid4().hex[:12]}"
    now = time.time()
    expires_at = (now + ttl_seconds) if ttl_seconds > 0 else None

    tools_tuple = tuple(allowed_tools)
    verbs_tuple = tuple(allowed_verbs)
    resources_tuple = tuple(allowed_resources)
    original_pid = delegator.original_initiating_principal_id

    depth = 0
    parent_gid = None
    if parent_grant is not None:
        if not parent_grant.is_valid(at_time=now):
            raise IdentitySecurityError("Parent delegation grant is invalid or revoked")
        if parent_grant.allow_subdelegation is False:
            raise IdentitySecurityError(
                f"Delegation grant '{parent_grant.grant_id}' does not allow sub-delegation"
            )
        if parent_grant.delegator_id.lower() == clean_delegatee:
            raise IdentitySecurityError(
                f"Delegation cycle detected: '{clean_delegatee}' is already delegator"
            )
        if parent_grant.depth + 1 > parent_grant.max_depth:
            raise IdentitySecurityError(
                f"Delegation depth limit exceeded: "
                f"{parent_grant.depth + 1} > {parent_grant.max_depth}"
            )
        depth = parent_grant.depth + 1
        max_depth = min(max_depth, parent_grant.max_depth)
        parent_gid = parent_grant.grant_id
        original_pid = parent_grant.original_principal_id or parent_grant.delegator_id
        if parent_grant.expires_at is not None:
            expires_at = (
                min(expires_at, parent_grant.expires_at)
                if expires_at is not None
                else parent_grant.expires_at
            )
        for s in scopes_tuple:
            if not parent_grant.has_scope(s):
                raise IdentitySecurityError(
                    f"Delegation scope violation: scope '{s}' exceeds parent grant"
                )
        for a in agents_tuple:
            if not parent_grant.is_agent_allowed(a):
                raise IdentitySecurityError(
                    f"Delegation agent violation: agent '{a}' exceeds parent grant"
                )
        if "*" not in parent_grant.allowed_tools:
            for t in tools_tuple:
                if t == "*" or not parent_grant.is_tool_allowed(t):
                    raise IdentitySecurityError(
                        f"Delegation tool violation: tool '{t}' exceeds parent grant"
                    )
        if "*" not in parent_grant.allowed_verbs:
            for v in verbs_tuple:
                if v == "*" or not parent_grant.is_verb_allowed(v):
                    raise IdentitySecurityError(
                        f"Delegation verb violation: verb '{v}' exceeds parent grant"
                    )
        if "*" not in parent_grant.allowed_resources:
            for r in resources_tuple:
                if r == "*" or not parent_grant.is_resource_allowed(r):
                    raise IdentitySecurityError(
                        f"Delegation resource violation: resource '{r}' exceeds parent grant"
                    )

    unsigned = DelegationGrant(
        grant_id=gid,
        delegator_id=canonicalize_unicode(delegator.principal_id).strip(),
        delegatee_id=clean_delegatee,
        allowed_agents=agents_tuple,
        scopes=scopes_tuple,
        parent_grant_id=parent_gid,
        revoked=False,
        expires_at=expires_at,
        issued_at=now,
        issuer=canonicalize_unicode(delegator.principal_id).strip(),
        version=2
        if (
            tools_tuple != ("*",)
            or verbs_tuple != ("*",)
            or resources_tuple != ("*",)
            or allow_subdelegation is not None
            or policy_constraints is not None
        )
        else 1,
        audience=canonicalize_unicode(audience).strip() if audience else None,
        depth=depth,
        max_depth=max_depth,
        nonce=uuid.uuid4().hex,
        signature=None,
        allowed_tools=tools_tuple,
        allowed_verbs=verbs_tuple,
        allowed_resources=resources_tuple,
        allow_subdelegation=allow_subdelegation,
        original_principal_id=original_pid,
        policy_constraints=dict(policy_constraints) if policy_constraints else None,
    )

    try:
        loaded_key = load_pem_private_key(privkey_pem, password=None)
    except Exception as exc:
        raise IdentitySecurityError(f"Failed to load Ed25519 private key: {exc}") from exc

    if not isinstance(loaded_key, Ed25519PrivateKey):
        raise IdentitySecurityError("Private key must be Ed25519")

    sig_bytes = loaded_key.sign(unsigned.payload_bytes())
    sig_b64 = base64.b64encode(sig_bytes).decode("ascii")

    return DelegationGrant(
        grant_id=unsigned.grant_id,
        delegator_id=unsigned.delegator_id,
        delegatee_id=unsigned.delegatee_id,
        allowed_agents=unsigned.allowed_agents,
        scopes=unsigned.scopes,
        parent_grant_id=unsigned.parent_grant_id,
        revoked=False,
        expires_at=unsigned.expires_at,
        issued_at=unsigned.issued_at,
        issuer=unsigned.issuer,
        version=unsigned.version,
        audience=unsigned.audience,
        depth=unsigned.depth,
        max_depth=unsigned.max_depth,
        nonce=unsigned.nonce,
        signature=sig_b64,
        allowed_tools=unsigned.allowed_tools,
        allowed_verbs=unsigned.allowed_verbs,
        allowed_resources=unsigned.allowed_resources,
        allow_subdelegation=unsigned.allow_subdelegation,
        original_principal_id=unsigned.original_principal_id,
        policy_constraints=unsigned.policy_constraints,
    )


def verify_signed_delegation_grant(
    grant: DelegationGrant,
    pubkey_pem: bytes,
    *,
    expected_delegatee: str | None = None,
    expected_delegator: str | None = None,
    expected_audience: str | None = None,
    at_time: float | None = None,
) -> tuple[bool, str]:
    """Verify cryptographic Ed25519 signature, expiration, and principal binding of a grant."""
    if not grant.signature:
        return False, "Delegation grant is unsigned"

    try:
        loaded_pub = load_pem_public_key(pubkey_pem)
    except Exception as exc:
        return False, f"Failed to load Ed25519 public key: {exc}"

    if not isinstance(loaded_pub, Ed25519PublicKey):
        return False, "Public key must be Ed25519"

    try:
        sig_bytes = base64.b64decode(grant.signature)
        loaded_pub.verify(sig_bytes, grant.payload_bytes())
    except (InvalidSignature, ValueError) as exc:
        return False, f"Cryptographic signature invalid: {exc}"

    if grant.revoked:
        return False, f"Delegation grant '{grant.grant_id}' has been revoked"

    now = at_time if at_time is not None else time.time()
    if grant.expires_at is not None and now > grant.expires_at:
        return False, f"Delegation grant '{grant.grant_id}' has expired"

    if expected_delegatee is not None:
        clean_exp_del = canonicalize_unicode(expected_delegatee).strip().lower()
        if grant.delegatee_id.lower() != clean_exp_del:
            return (
                False,
                f"Delegatee mismatch: expected '{expected_delegatee}', got '{grant.delegatee_id}'",
            )

    if expected_delegator is not None:
        clean_exp_par = canonicalize_unicode(expected_delegator).strip().lower()
        if grant.delegator_id.lower() != clean_exp_par:
            return (
                False,
                f"Delegator mismatch: expected '{expected_delegator}', got '{grant.delegator_id}'",
            )

    if expected_audience is not None and grant.audience is not None:
        clean_exp_aud = canonicalize_unicode(expected_audience).strip().lower()
        if grant.audience.lower() != clean_exp_aud:
            return (
                False,
                f"Audience mismatch: expected '{expected_audience}', got '{grant.audience}'",
            )

    return True, "Delegation grant valid"


@dataclass(frozen=True, slots=True)
class CallerContext:
    """Authenticated caller context establishing immutable trust boundaries."""

    principal_type: PrincipalType
    principal_id: str
    authenticated: bool
    trust_domain: str
    scopes: tuple[str, ...] = ()
    allowed_agents: tuple[str, ...] = ()
    delegated_by: str | None = None
    delegation_grant_id: str | None = None
    claimed_identity: str | None = None
    authenticated_principal_id: str | None = None
    delegation_grant: DelegationGrant | None = None
    audience: str | None = None
    credential: CredentialMetadata | None = None
    initiating_principal_id: str | None = None
    session_id: str | None = None
    tenant_id: str = DEFAULT_TENANT_ID
    org_id: str | None = None
    team_id: str | None = None
    app_id: str | None = None
    roles: tuple[str, ...] = ()

    @property
    def is_admin_principal(self) -> bool:
        """True if caller is an authenticated non-agent principal eligible for admin roles."""
        return self.authenticated and self.principal_type not in (
            PrincipalType.AUTHENTICATED_AGENT,
            PrincipalType.DELEGATED_AGENT,
            PrincipalType.UNAUTHENTICATED_CALLER,
        )

    def has_role(self, role: EnterpriseRole | str) -> bool:
        """Check whether principal holds the specified EnterpriseRole."""
        target = role.value if isinstance(role, EnterpriseRole) else str(role).strip().lower()
        try:
            role_enum = EnterpriseRole(target)
        except ValueError:
            return False
        if role_enum in ADMIN_ONLY_ROLES and not self.is_admin_principal:
            return False
        return target in {str(r).strip().lower() for r in self.roles}

    @property
    def is_platform_admin(self) -> bool:
        """True only when explicitly granted cross-tenant platform:admin scope."""
        return self.authenticated and "platform:admin" in self.scopes

    @property
    def authenticated_identity(self) -> str:
        """The immutable authenticated transport principal identity."""
        return self.authenticated_principal_id or self.principal_id

    @property
    def delegated_principal_id(self) -> str | None:
        """The verified delegating principal ID, if executing under delegation."""
        return self.delegated_by

    @property
    def original_initiating_principal_id(self) -> str:
        """The root principal that initiated the current execution or delegation chain."""
        if self.initiating_principal_id:
            return self.initiating_principal_id
        if self.delegation_grant is not None and self.delegation_grant.original_principal_id:
            return self.delegation_grant.original_principal_id
        if self.delegated_by:
            return self.delegated_by
        return self.authenticated_identity

    def is_action_allowed_by_delegation(self, *, tool: str, verb: str, resource: str) -> bool:
        """Check whether an attached delegation grant permits the requested action."""
        if self.delegation_grant is None:
            return True
        return self.delegation_grant.is_action_allowed(tool=tool, verb=verb, resource=resource)

    @property
    def effective_principal_id(self) -> str:
        """The canonical verified execution principal under whose authority the action runs.

        Never allows an unverified claimed_identity to override authenticated_identity.
        """
        if self.authenticated:
            return self.authenticated_identity
        return self.principal_id

    @property
    def is_trusted_operator(self) -> bool:
        """True if the caller is an authenticated operator, local process, or holds system:admin."""
        if not self.authenticated:
            return False
        if "system:admin" in self.scopes or "*" in self.scopes:
            return True
        if self.roles:
            low_roles = {str(r).strip().lower() for r in self.roles}
            if not (low_roles & _OPERATOR_CAPABLE_ROLES):
                return False
            return self.principal_type in (
                PrincipalType.LOCAL_PROCESS,
                PrincipalType.AUTHENTICATED_OPERATOR,
                PrincipalType.HUMAN_OPERATOR,
            )
        return self.principal_type in (
            PrincipalType.LOCAL_PROCESS,
            PrincipalType.AUTHENTICATED_OPERATOR,
        )

    @property
    def is_approver(self) -> bool:
        """True if caller has authenticated human approver or operator authority."""
        if not self.authenticated:
            return False
        if self.is_trusted_operator:
            return True
        if self.principal_type in (PrincipalType.HUMAN_APPROVER, PrincipalType.HUMAN_OPERATOR):
            return self.has_scope("crossings:approve") or self.has_scope("approvals:resolve")
        return False

    def has_scope(self, scope: str) -> bool:
        """Check whether principal holds the specified permission scope (via scopes or roles)."""
        if "*" in self.scopes or "system:admin" in self.scopes:
            return True
        if scope in self.scopes:
            return True
        if ":" in scope:
            prefix = scope.split(":", 1)[0]
            if f"{prefix}:*" in self.scopes:
                return True
        if self.roles:
            effective_roles = tuple(
                r
                for r in self.roles
                if self.is_admin_principal
                or str(r).strip().lower() not in {ar.value for ar in ADMIN_ONLY_ROLES}
            )
            if scope in scopes_for_roles(effective_roles):
                return True
        return False

    def is_agent_allowed(self, agent_id: str) -> bool:
        """Validate if this principal has verified authority to act as or on behalf of agent_id."""
        clean = canonicalize_unicode(agent_id).strip().lower()
        if not clean:
            return False

        # 1. Trusted operators and local processes can act as any agent
        # (unless explicitly restricted by allowed_agents without wildcard)
        if self.is_trusted_operator:
            if not self.allowed_agents or "*" in self.allowed_agents:
                return True
            return clean in (a.lower() for a in self.allowed_agents)

        # 2. Authenticated agents or delegated principals:
        if self.authenticated:
            if "*" in self.allowed_agents:
                return True
            if clean in (a.lower() for a in self.allowed_agents):
                return True
            clean_principal = canonicalize_unicode(self.principal_id).strip().lower()
            return clean == clean_principal

        # 3. Unauthenticated callers:
        # Cannot assert reserved system identities
        if clean in _RESERVED_SYSTEM_IDENTIFIERS:
            return False
        # If caller specified client_identity, must match
        clean_principal = canonicalize_unicode(self.principal_id).strip().lower()
        if (
            clean_principal
            and not clean_principal.startswith("loopback@")
            and not clean_principal.startswith("anonymous@")
        ):
            return clean == clean_principal
        # In loopback development mode without client_identity
        return self.trust_domain == "local_loopback"

    def validate_identity_claims(
        self,
        claimed_agent_id: str,
        claimed_provenance_trust: str | None = None,
    ) -> None:
        """Validate that caller is permitted to assert the claimed identity and trust."""
        clean_agent = canonicalize_unicode(claimed_agent_id).strip().lower()
        if not clean_agent:
            raise IdentitySecurityError("Agent identity claim cannot be empty")

        if not self.is_trusted_operator:
            # Unauthenticated or non-operator caller cannot impersonate system/admin identities
            if clean_agent in _RESERVED_SYSTEM_IDENTIFIERS:
                raise IdentitySecurityError(
                    f"Caller '{self.principal_id}' cannot "
                    f"claim reserved system identity '{claimed_agent_id}'"
                )
            # Unauthenticated caller cannot assert 'trusted' provenance directly
            if claimed_provenance_trust == "trusted":
                raise IdentitySecurityError(
                    f"Caller '{self.principal_id}' is not an authenticated operator "
                    "and cannot assert trust='trusted'"
                )

        if not self.is_agent_allowed(claimed_agent_id):
            raise IdentitySecurityError(
                f"Principal '{self.principal_id}' is not authorized to "
                f"assert identity '{claimed_agent_id}'"
            )

    def bound_agent_id(self, requested_agent: str | None = None) -> str:
        """Bind or resolve effective agent identifier, failing closed if unauthorized."""
        if requested_agent and requested_agent.strip():
            clean = canonicalize_unicode(requested_agent).strip()
            if not self.is_agent_allowed(clean):
                raise IdentitySecurityError(
                    f"Principal '{self.principal_id}' is not authorized to "
                    f"bind agent '{requested_agent}'"
                )
            return clean
        if self.principal_type == PrincipalType.AUTHENTICATED_AGENT:
            return self.principal_id
        if len(self.allowed_agents) == 1 and self.allowed_agents[0] != "*":
            return self.allowed_agents[0]
        return self.principal_id or "default-agent"

    def validate_lifecycle(
        self,
        *,
        revocation_registry: CredentialRevocationRegistry | None = None,
        at_time: float | None = None,
        allow_local_dev: bool = True,
        expected_issuer: str | None = None,
        expected_session_id: str | None = None,
        expected_tenant_id: str | None = None,
    ) -> None:
        """Verify caller authentication, credential validity, local-dev policy, and revocation."""
        if not self.authenticated:
            raise IdentitySecurityError(
                f"Caller '{self.principal_id}' is not authenticated"
            )
        if not self.tenant_id or not self.tenant_id.strip():
            raise IdentitySecurityError("Authenticated caller must have a non-empty tenant_id")
        if expected_tenant_id is not None and self.tenant_id != expected_tenant_id:
            raise IdentitySecurityError(
                f"Tenant mismatch: caller bound to '{self.tenant_id}', "
                f"expected '{expected_tenant_id}'"
            )
        if self.credential is not None:
            if not allow_local_dev and self.credential.is_local_dev:
                raise IdentitySecurityError(
                    f"Local development identity '{self.principal_id}' is not permitted "
                    "in production authentication mode"
                )
            if not self.credential.is_valid(at_time=at_time, expected_issuer=expected_issuer):
                raise IdentitySecurityError(
                    f"Credential for '{self.principal_id}' is expired, future-dated, "
                    "or issued by an untrusted issuer"
                )
        if expected_session_id is not None and self.session_id != expected_session_id:
            raise IdentitySecurityError(
                f"Session mismatch: credential bound to '{self.session_id}', "
                f"used in '{expected_session_id}'"
            )
        reg = revocation_registry or get_default_revocation_registry()
        if reg.is_caller_revoked(self):
            raise IdentitySecurityError(
                f"Credential or principal '{self.authenticated_identity}' has been revoked"
            )

    def to_dict(self) -> dict[str, Any]:
        return {
            "principal_type": self.principal_type.value,
            "principal_id": self.principal_id,
            "authenticated": self.authenticated,
            "trust_domain": self.trust_domain,
            "scopes": list(self.scopes),
            "allowed_agents": list(self.allowed_agents),
            "delegated_by": self.delegated_by,
            "delegation_grant_id": self.delegation_grant_id,
            "claimed_identity": self.claimed_identity,
            "authenticated_principal_id": self.authenticated_principal_id,
            "effective_principal_id": self.effective_principal_id,
            "initiating_principal_id": self.original_initiating_principal_id,
            "session_id": self.session_id,
            "tenant_id": self.tenant_id,
            "org_id": self.org_id,
            "team_id": self.team_id,
            "app_id": self.app_id,
            "roles": list(self.roles),
            "audience": self.audience,
            "credential": self.credential.to_dict() if self.credential is not None else None,
        }


def resolve_authenticated_tenant_id(
    caller_context: CallerContext | None,
    claimed_tenant_id: str | None = None,
    *,
    require_explicit: bool = False,
) -> str:
    """Derive tenant_id strictly from authenticated CallerContext, rejecting mismatches."""
    if caller_context is None:
        if require_explicit:
            raise IdentitySecurityError("Authenticated caller context is required for tenant scope")
        return normalize_tenant_id(claimed_tenant_id)
    auth_tenant = normalize_tenant_id(caller_context.tenant_id)
    if require_explicit and not caller_context.authenticated:
        raise IdentitySecurityError("Unauthenticated caller cannot establish tenant scope")
    if claimed_tenant_id is not None:
        clean_claimed = normalize_tenant_id(claimed_tenant_id)
        if clean_claimed != auth_tenant and not caller_context.is_platform_admin:
            raise IdentitySecurityError(
                f"Cross-tenant access denied: caller bound to tenant '{auth_tenant}' "
                f"cannot access tenant '{clean_claimed}'"
            )
        return clean_claimed
    return auth_tenant


def make_local_caller_context(
    principal_id: str = "local_operator",
    *,
    session_id: str | None = None,
    tenant_id: str = DEFAULT_TENANT_ID,
) -> CallerContext:
    """Create local-development caller context for in-process SDK execution."""
    clean_tenant = normalize_tenant_id(tenant_id)
    return CallerContext(
        principal_type=PrincipalType.LOCAL_PROCESS,
        principal_id=principal_id,
        authenticated=True,
        trust_domain="local_boundary",
        scopes=("*",),
        allowed_agents=("*",),
        authenticated_principal_id=principal_id,
        initiating_principal_id=principal_id,
        session_id=session_id,
        tenant_id=clean_tenant,
        credential=CredentialMetadata(
            auth_method="local_process",
            issuer="local_boundary",
            credential_id=f"local:{principal_id}",
            issued_at=time.time(),
            expires_at=None,
            assurance_level=AuthAssuranceLevel.LOCAL_DEV_EPHEMERAL,
            session_id=session_id,
            is_local_dev=True,
        ),
    )


def _b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64url_decode(text: str) -> bytes:
    pad = "=" * ((4 - len(text) % 4) % 4)
    return base64.urlsafe_b64decode(text + pad)


def issue_signed_principal_token(
    *,
    principal_id: str,
    principal_type: PrincipalType = PrincipalType.AUTHENTICATED_AGENT,
    issuer: str,
    scopes: tuple[str, ...] | list[str] = DEFAULT_AGENT_SCOPES,
    allowed_agents: tuple[str, ...] | list[str] | None = None,
    ttl_seconds: float = 3600.0,
    audience: str | None = None,
    session_id: str | None = None,
    credential_id: str | None = None,
    trust_domain: str = "signed_token",
    delegated_by: str | None = None,
    delegation_grant_id: str | None = None,
    initiating_principal_id: str | None = None,
    tenant_id: str = DEFAULT_TENANT_ID,
    org_id: str | None = None,
    team_id: str | None = None,
    app_id: str | None = None,
    roles: tuple[str, ...] | list[str] = (),
    privkey_pem: bytes | None = None,
    hmac_secret: bytes | None = None,
) -> str:
    """Issue a signed, bounded-validity principal token (Ed25519 or HMAC-SHA256)."""
    clean_pid = canonicalize_unicode(principal_id).strip()
    clean_issuer = canonicalize_unicode(issuer).strip()
    if not clean_pid:
        raise IdentitySecurityError("principal_id cannot be empty")
    if clean_pid.lower() in _RESERVED_SYSTEM_IDENTIFIERS:
        raise IdentitySecurityError(f"Cannot issue token for reserved identifier '{principal_id}'")
    if not clean_issuer:
        raise IdentitySecurityError("issuer cannot be empty")
    if ttl_seconds <= 0:
        raise IdentitySecurityError("ttl_seconds must be positive")
    if (privkey_pem is None) == (hmac_secret is None):
        raise IdentitySecurityError("Provide exactly one of privkey_pem or hmac_secret")

    now = time.time()
    cred_id = credential_id or f"cred-{uuid.uuid4().hex[:16]}"
    agents = tuple(allowed_agents) if allowed_agents is not None else (clean_pid,)
    alg = "EdDSA" if privkey_pem is not None else "HS256"
    payload = {
        "token_version": "1",
        "alg": alg,
        "credential_id": cred_id,
        "principal_id": clean_pid,
        "principal_type": principal_type.value,
        "issuer": clean_issuer,
        "audience": canonicalize_unicode(audience).strip() if audience else None,
        "trust_domain": trust_domain,
        "scopes": list(scopes),
        "allowed_agents": list(agents),
        "session_id": session_id,
        "delegated_by": delegated_by,
        "delegation_grant_id": delegation_grant_id,
        "initiating_principal_id": initiating_principal_id or clean_pid,
        "tenant_id": normalize_tenant_id(tenant_id),
        "org_id": org_id,
        "team_id": team_id,
        "app_id": app_id,
        "roles": [str(r).strip().lower() for r in roles if str(r).strip()],
        "issued_at": now,
        "expires_at": now + float(ttl_seconds),
    }
    payload_bytes = canonicalize_json(payload).encode("utf-8")
    if privkey_pem is not None:
        try:
            key = load_pem_private_key(privkey_pem, password=None)
        except Exception as exc:
            raise IdentitySecurityError(f"Failed to load Ed25519 private key: {exc}") from exc
        if not isinstance(key, Ed25519PrivateKey):
            raise IdentitySecurityError("Private key must be Ed25519")
        sig = key.sign(payload_bytes)
    else:
        assert hmac_secret is not None
        if len(hmac_secret) < 16:
            raise IdentitySecurityError("hmac_secret must be at least 16 bytes")
        sig = hmac.new(hmac_secret, payload_bytes, hashlib.sha256).digest()
    return f"act1.{_b64url_encode(payload_bytes)}.{_b64url_encode(sig)}"


def verify_signed_principal_token(
    token: str,
    *,
    pubkey_pem: bytes | None = None,
    hmac_secret: bytes | None = None,
    expected_issuer: str | None = None,
    expected_audience: str | None = None,
    expected_session_id: str | None = None,
    revocation_registry: CredentialRevocationRegistry | None = None,
    at_time: float | None = None,
) -> CallerContext:
    """Verify a signed principal token and return an authenticated CallerContext."""
    parts = token.strip().split(".")
    if len(parts) != 3 or parts[0] != "act1":
        raise IdentitySecurityError("Malformed signed principal token")
    try:
        payload_bytes = _b64url_decode(parts[1])
        sig_bytes = _b64url_decode(parts[2])
        payload = json.loads(payload_bytes.decode("utf-8"))
    except Exception as exc:
        raise IdentitySecurityError(f"Malformed signed principal token payload: {exc}") from exc

    if not isinstance(payload, dict) or payload.get("token_version") != "1":
        raise IdentitySecurityError("Unsupported signed principal token version")

    alg = payload.get("alg")
    canonical_bytes = canonicalize_json(payload).encode("utf-8")
    if alg == "EdDSA":
        if pubkey_pem is None:
            raise IdentitySecurityError("Ed25519 public key required for EdDSA token")
        try:
            pub = load_pem_public_key(pubkey_pem)
        except Exception as exc:
            raise IdentitySecurityError(f"Failed to load Ed25519 public key: {exc}") from exc
        if not isinstance(pub, Ed25519PublicKey):
            raise IdentitySecurityError("Public key must be Ed25519")
        try:
            pub.verify(sig_bytes, canonical_bytes)
        except InvalidSignature as exc:
            raise IdentitySecurityError("Principal token signature invalid") from exc
    elif alg == "HS256":
        if hmac_secret is None or len(hmac_secret) < 16:
            raise IdentitySecurityError("HMAC secret required for HS256 token")
        expected_sig = hmac.new(hmac_secret, canonical_bytes, hashlib.sha256).digest()
        if not hmac.compare_digest(sig_bytes, expected_sig):
            raise IdentitySecurityError("Principal token HMAC invalid")
    else:
        raise IdentitySecurityError(f"Unsupported token algorithm: {alg!r}")

    principal_id = str(payload.get("principal_id", "")).strip()
    if not principal_id or principal_id.lower() in _RESERVED_SYSTEM_IDENTIFIERS:
        raise IdentitySecurityError("Invalid or reserved principal_id in token")

    issuer = str(payload.get("issuer", "")).strip()
    if not issuer:
        raise IdentitySecurityError("Missing issuer in principal token")
    if expected_issuer is not None and issuer.lower() != expected_issuer.strip().lower():
        raise IdentitySecurityError(
            f"Untrusted token issuer: expected '{expected_issuer}', got '{issuer}'"
        )

    tok_aud = payload.get("audience")
    if expected_audience is not None and (
        not isinstance(tok_aud, str)
        or tok_aud.strip().lower() != expected_audience.strip().lower()
    ):
        raise IdentitySecurityError(
            f"Token audience mismatch: expected '{expected_audience}', got '{tok_aud}'"
        )

    issued_at = payload.get("issued_at")
    expires_at = payload.get("expires_at")
    if not isinstance(issued_at, (int, float)) or not isinstance(expires_at, (int, float)):
        raise IdentitySecurityError("Principal token requires numeric issued_at and expires_at")

    cred_id = str(payload.get("credential_id", "")).strip()
    if not cred_id:
        raise IdentitySecurityError("Principal token requires credential_id")

    try:
        p_type = PrincipalType(str(payload.get("principal_type")))
    except ValueError as exc:
        raise IdentitySecurityError(f"Invalid principal_type in token: {exc}") from exc

    sess_id = str(payload["session_id"]) if payload.get("session_id") is not None else None
    cred = CredentialMetadata(
        auth_method="signed_ed25519" if alg == "EdDSA" else "signed_hmac",
        issuer=issuer,
        credential_id=cred_id,
        issued_at=float(issued_at),
        expires_at=float(expires_at),
        assurance_level=AuthAssuranceLevel.SIGNED_TOKEN,
        session_id=sess_id,
        is_local_dev=False,
    )
    ctx = CallerContext(
        principal_type=p_type,
        principal_id=principal_id,
        authenticated=True,
        trust_domain=str(payload.get("trust_domain", "signed_token")),
        scopes=tuple(str(s) for s in payload.get("scopes", ())),
        allowed_agents=tuple(str(a) for a in payload.get("allowed_agents", (principal_id,))),
        delegated_by=str(payload["delegated_by"]) if payload.get("delegated_by") else None,
        delegation_grant_id=(
            str(payload["delegation_grant_id"]) if payload.get("delegation_grant_id") else None
        ),
        authenticated_principal_id=principal_id,
        audience=str(tok_aud) if tok_aud is not None else None,
        credential=cred,
        initiating_principal_id=(
            str(payload["initiating_principal_id"])
            if payload.get("initiating_principal_id")
            else principal_id
        ),
        session_id=sess_id,
        tenant_id=normalize_tenant_id(payload.get("tenant_id")),
        org_id=str(payload["org_id"]) if payload.get("org_id") else None,
        team_id=str(payload["team_id"]) if payload.get("team_id") else None,
        app_id=str(payload["app_id"]) if payload.get("app_id") else None,
        roles=tuple(str(r).strip().lower() for r in payload.get("roles", ()) if str(r).strip()),
    )
    ctx.validate_lifecycle(
        revocation_registry=revocation_registry,
        at_time=at_time,
        allow_local_dev=False,
        expected_issuer=expected_issuer,
        expected_session_id=expected_session_id,
    )
    return ctx


def _find_parent_in_principals(
    parent_id: str,
    token_principals: Mapping[str, Any],
) -> tuple[tuple[str, ...], tuple[str, ...]] | None:
    """Find scopes and allowed_agents of a parent principal in token_principals mapping."""
    clean_parent = canonicalize_unicode(parent_id).strip().lower()
    for entry in token_principals.values():
        if isinstance(entry, CallerContext):
            if entry.principal_id.lower() == clean_parent:
                return entry.scopes, entry.allowed_agents
        elif isinstance(entry, str):
            if entry.lower() == clean_parent:
                return DEFAULT_AGENT_SCOPES, (entry,)
        elif isinstance(entry, dict):
            pid = str(entry.get("principal_id", "")).strip().lower()
            if pid == clean_parent:
                raw_scopes = entry.get("scopes", DEFAULT_AGENT_SCOPES)
                scopes_tuple = tuple(raw_scopes) if isinstance(raw_scopes, (list, tuple)) else ()
                raw_allowed = entry.get("allowed_agents")
                allowed_tuple = (
                    tuple(raw_allowed) if isinstance(raw_allowed, (list, tuple)) else (pid,)
                )
                return scopes_tuple, allowed_tuple
    return None


def _normalize_fingerprint(fp: str) -> str:
    clean = canonicalize_unicode(fp).strip().lower()
    if clean.startswith("sha256:"):
        clean = clean[7:]
    clean = clean.replace(":", "")
    return f"sha256:{clean}"


@dataclass(frozen=True, slots=True)
class CertificateIdentity:
    """Validated X.509 transport identity extracted from an authenticated TLS socket."""

    sha256_fingerprint: str
    subject_cn: str | None
    san_uris: tuple[str, ...]
    san_dns: tuple[str, ...]
    issuer_cn: str | None
    issuer_dn: str
    serial_number: str
    not_valid_before: datetime
    not_valid_after: datetime

    def is_currently_valid(self, at_time: float | None = None) -> bool:
        """Return True if certificate validity window covers at_time."""
        now_dt = (
            datetime.fromtimestamp(at_time, UTC) if at_time is not None else datetime.now(UTC)
        )
        return self.not_valid_before <= now_dt <= self.not_valid_after


def extract_certificate_identity(der_bytes: bytes) -> CertificateIdentity:
    """Extract canonical CertificateIdentity from DER-encoded X.509 peer certificate."""
    if not der_bytes:
        raise IdentitySecurityError("Empty TLS peer certificate")
    try:
        cert = x509.load_der_x509_certificate(der_bytes)
    except Exception as exc:
        raise IdentitySecurityError(f"Malformed TLS peer certificate: {exc}") from exc

    fp = f"sha256:{hashlib.sha256(der_bytes).hexdigest().lower()}"

    subject_cn: str | None = None
    cn_attrs = cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
    if cn_attrs:
        subject_cn = str(cn_attrs[0].value)

    issuer_cn: str | None = None
    issuer_cn_attrs = cert.issuer.get_attributes_for_oid(NameOID.COMMON_NAME)
    if issuer_cn_attrs:
        issuer_cn = str(issuer_cn_attrs[0].value)

    san_uris: list[str] = []
    san_dns: list[str] = []
    try:
        san_ext = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        san_uris = [
            str(u).strip() for u in san_ext.get_values_for_type(x509.UniformResourceIdentifier)
        ]
        san_dns = [str(d).strip().lower() for d in san_ext.get_values_for_type(x509.DNSName)]
    except x509.ExtensionNotFound:
        pass

    return CertificateIdentity(
        sha256_fingerprint=fp,
        subject_cn=subject_cn,
        san_uris=tuple(san_uris),
        san_dns=tuple(san_dns),
        issuer_cn=issuer_cn,
        issuer_dn=cert.issuer.rfc4514_string(),
        serial_number=format(cert.serial_number, "x"),
        not_valid_before=cert.not_valid_before_utc,
        not_valid_after=cert.not_valid_after_utc,
    )


@dataclass(frozen=True, slots=True)
class CertificatePrincipalBinding:
    """Explicit trusted mapping between an X.509 client certificate and an app principal."""

    principal_id: str
    principal_type: PrincipalType = PrincipalType.AUTHENTICATED_AGENT
    fingerprints: tuple[str, ...] = ()
    san_uris: tuple[str, ...] = ()
    allowed_issuers: tuple[str, ...] = ()
    scopes: tuple[str, ...] = DEFAULT_AGENT_SCOPES
    allowed_agents: tuple[str, ...] = ()
    trust_domain: str = "mtls"
    revoked: bool = False
    expires_at: float | None = None
    tenant_id: str = DEFAULT_TENANT_ID
    org_id: str | None = None


class MTLSPrincipalRegistry:
    """Thread-safe registry binding mTLS client certificates to application principals."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._bindings: dict[str, CertificatePrincipalBinding] = {}
        self._revoked_fingerprints: set[str] = set()
        self._audit_events: list[dict[str, Any]] = []

    def _record_event(self, event_type: str, **details: Any) -> None:
        self._audit_events.append(
            {"ts": time.time(), "event": event_type, **details}
        )
        if len(self._audit_events) > 2000:
            self._audit_events = self._audit_events[-2000:]

    def audit_events(self) -> list[dict[str, Any]]:
        with self._lock:
            return [dict(ev) for ev in self._audit_events]

    def register_binding(self, binding: CertificatePrincipalBinding) -> None:
        """Register or update a principal's certificate binding, rejecting ambiguous claims."""
        clean_pid = canonicalize_unicode(binding.principal_id).strip()
        if not clean_pid:
            raise IdentitySecurityError("Certificate binding requires non-empty principal_id")
        norm_fps = tuple(_normalize_fingerprint(fp) for fp in binding.fingerprints if fp)
        norm_uris = tuple(canonicalize_unicode(u).strip() for u in binding.san_uris if u)
        if not norm_fps and not norm_uris:
            raise IdentitySecurityError(
                f"Certificate binding for '{clean_pid}' must specify fingerprints or san_uris"
            )
        allowed_agents = binding.allowed_agents or (clean_pid,)
        normalized = CertificatePrincipalBinding(
            principal_id=clean_pid,
            principal_type=binding.principal_type,
            fingerprints=norm_fps,
            san_uris=norm_uris,
            allowed_issuers=tuple(binding.allowed_issuers),
            scopes=tuple(binding.scopes),
            allowed_agents=tuple(allowed_agents),
            trust_domain=binding.trust_domain,
            revoked=binding.revoked,
            expires_at=binding.expires_at,
            tenant_id=normalize_tenant_id(binding.tenant_id),
            org_id=binding.org_id,
        )
        with self._lock:
            for existing_pid, existing in self._bindings.items():
                if existing_pid.lower() == clean_pid.lower() or existing.revoked:
                    continue
                if set(norm_fps) & set(existing.fingerprints):
                    raise IdentitySecurityError(
                        f"Ambiguous certificate fingerprint mapping: already bound to "
                        f"'{existing.principal_id}'"
                    )
                if set(norm_uris) & set(existing.san_uris):
                    raise IdentitySecurityError(
                        f"Ambiguous SAN URI mapping: already bound to '{existing.principal_id}'"
                    )
            self._bindings[clean_pid.lower()] = normalized
            self._record_event(
                "cert_binding_registered",
                principal_id=clean_pid,
                fingerprints=list(norm_fps),
                san_uris=list(norm_uris),
            )

    @classmethod
    def from_dict(cls, mapping: Mapping[str, Any]) -> MTLSPrincipalRegistry:
        """Build MTLSPrincipalRegistry from configuration dictionary keyed by principal_id."""
        reg = cls()
        for key, raw in mapping.items():
            if isinstance(raw, CertificatePrincipalBinding):
                reg.register_binding(raw)
                continue
            if not isinstance(raw, Mapping):
                raise IdentitySecurityError(
                    f"Invalid cert_principals entry for '{key}'"
                )
            pid = str(raw.get("principal_id", key))
            fps_raw = raw.get("fingerprints") or (
                [raw["fingerprint"]] if raw.get("fingerprint") else []
            )
            uris_raw = raw.get("san_uris") or (
                [raw["san_uri"]] if raw.get("san_uri") else []
            )
            issuers_raw = raw.get("allowed_issuers") or ()
            scopes_raw = raw.get("scopes", DEFAULT_AGENT_SCOPES)
            agents_raw = raw.get("allowed_agents") or (pid,)
            p_type = PrincipalType(raw.get("principal_type", PrincipalType.AUTHENTICATED_AGENT))
            reg.register_binding(
                CertificatePrincipalBinding(
                    principal_id=pid,
                    principal_type=p_type,
                    fingerprints=tuple(str(f) for f in fps_raw),
                    san_uris=tuple(str(u) for u in uris_raw),
                    allowed_issuers=tuple(str(i) for i in issuers_raw),
                    scopes=tuple(str(s) for s in scopes_raw),
                    allowed_agents=tuple(str(a) for a in agents_raw),
                    trust_domain=str(raw.get("trust_domain", "mtls")),
                    revoked=bool(raw.get("revoked", False)),
                    expires_at=(
                        float(raw["expires_at"]) if raw.get("expires_at") is not None else None
                    ),
                    tenant_id=normalize_tenant_id(raw.get("tenant_id")),
                    org_id=str(raw["org_id"]) if raw.get("org_id") is not None else None,
                )
            )
        return reg

    def revoke_certificate(self, fingerprint: str, *, reason: str = "manual_revocation") -> None:
        """Revoke a specific certificate fingerprint immediately."""
        norm = _normalize_fingerprint(fingerprint)
        with self._lock:
            self._revoked_fingerprints.add(norm)
            self._record_event("cert_revoked", fingerprint=norm, reason=reason)

    def revoke_principal(self, principal_id: str, *, reason: str = "manual_revocation") -> bool:
        """Revoke all certificate bindings for a principal."""
        clean = canonicalize_unicode(principal_id).strip().lower()
        with self._lock:
            existing = self._bindings.get(clean)
            if existing is None:
                return False
            for fp in existing.fingerprints:
                self._revoked_fingerprints.add(fp)
            self._bindings[clean] = CertificatePrincipalBinding(
                principal_id=existing.principal_id,
                principal_type=existing.principal_type,
                fingerprints=existing.fingerprints,
                san_uris=existing.san_uris,
                allowed_issuers=existing.allowed_issuers,
                scopes=existing.scopes,
                allowed_agents=existing.allowed_agents,
                trust_domain=existing.trust_domain,
                revoked=True,
                expires_at=existing.expires_at,
                tenant_id=existing.tenant_id,
                org_id=existing.org_id,
            )
            self._record_event(
                "principal_cert_revoked", principal_id=existing.principal_id, reason=reason
            )
            return True

    def rotate_certificate(
        self,
        principal_id: str,
        *,
        new_fingerprint: str | None = None,
        new_san_uri: str | None = None,
        old_fingerprint: str | None = None,
        revoke_old: bool = True,
    ) -> CertificatePrincipalBinding:
        """Rotate a principal's certificate, optionally revoking the old fingerprint."""
        clean = canonicalize_unicode(principal_id).strip().lower()
        with self._lock:
            existing = self._bindings.get(clean)
            if existing is None:
                raise IdentitySecurityError(
                    f"Cannot rotate certificate: principal '{principal_id}' not registered"
                )
            if existing.revoked:
                raise IdentitySecurityError(
                    f"Cannot rotate certificate for revoked principal '{principal_id}'"
                )
            fps = list(existing.fingerprints)
            if revoke_old:
                if old_fingerprint:
                    norm_old = _normalize_fingerprint(old_fingerprint)
                    self._revoked_fingerprints.add(norm_old)
                    fps = [f for f in fps if f != norm_old]
                else:
                    for fp in fps:
                        self._revoked_fingerprints.add(fp)
                    fps = []
            if new_fingerprint:
                norm_new = _normalize_fingerprint(new_fingerprint)
                if norm_new in self._revoked_fingerprints:
                    raise IdentitySecurityError("Cannot rotate to an already-revoked certificate")
                if norm_new not in fps:
                    fps.append(norm_new)

            uris = list(existing.san_uris)
            if new_san_uri and new_san_uri not in uris:
                uris.append(canonicalize_unicode(new_san_uri).strip())

            updated = CertificatePrincipalBinding(
                principal_id=existing.principal_id,
                principal_type=existing.principal_type,
                fingerprints=tuple(fps),
                san_uris=tuple(uris),
                allowed_issuers=existing.allowed_issuers,
                scopes=existing.scopes,
                allowed_agents=existing.allowed_agents,
                trust_domain=existing.trust_domain,
                revoked=False,
                expires_at=existing.expires_at,
                tenant_id=existing.tenant_id,
                org_id=existing.org_id,
            )
            self._bindings[clean] = updated
            self._record_event(
                "cert_rotated",
                principal_id=existing.principal_id,
                new_fingerprint=new_fingerprint,
                revoke_old=revoke_old,
            )
            return updated

    def resolve_certificate(
        self,
        cert_id: CertificateIdentity,
        *,
        at_time: float | None = None,
    ) -> CertificatePrincipalBinding:
        """Resolve an authenticated TLS peer certificate to its unique principal binding."""
        now = at_time if at_time is not None else time.time()
        if not cert_id.is_currently_valid(at_time=now):
            raise IdentitySecurityError(
                f"Client certificate '{cert_id.sha256_fingerprint}' is expired or not yet valid"
            )

        with self._lock:
            if cert_id.sha256_fingerprint in self._revoked_fingerprints:
                self._record_event(
                    "cert_rejected_revoked", fingerprint=cert_id.sha256_fingerprint
                )
                raise IdentitySecurityError(
                    f"Client certificate '{cert_id.sha256_fingerprint}' has been revoked"
                )

            matches: list[CertificatePrincipalBinding] = []
            for binding in self._bindings.values():
                fp_match = cert_id.sha256_fingerprint in binding.fingerprints
                uri_match = bool(set(cert_id.san_uris) & set(binding.san_uris))
                if fp_match or uri_match:
                    matches.append(binding)

            if len(matches) > 1:
                self._record_event(
                    "cert_rejected_ambiguous", fingerprint=cert_id.sha256_fingerprint
                )
                raise IdentitySecurityError(
                    f"Ambiguous certificate mapping for '{cert_id.sha256_fingerprint}'"
                )
            if not matches:
                self._record_event(
                    "cert_rejected_unknown",
                    fingerprint=cert_id.sha256_fingerprint,
                    san_uris=list(cert_id.san_uris),
                )
                raise IdentitySecurityError(
                    f"Client certificate '{cert_id.sha256_fingerprint}' is not registered "
                    "to any application principal"
                )

            binding = matches[0]
            if binding.revoked:
                raise IdentitySecurityError(
                    f"Certificate binding for principal '{binding.principal_id}' is revoked"
                )
            if binding.expires_at is not None and now > binding.expires_at:
                raise IdentitySecurityError(
                    f"Certificate binding for principal '{binding.principal_id}' has expired"
                )
            if binding.allowed_issuers:
                issuer_match = cert_id.issuer_dn in binding.allowed_issuers or (
                    cert_id.issuer_cn is not None and cert_id.issuer_cn in binding.allowed_issuers
                )
                if not issuer_match:
                    self._record_event(
                        "cert_rejected_issuer",
                        fingerprint=cert_id.sha256_fingerprint,
                        issuer=cert_id.issuer_dn,
                    )
                    raise IdentitySecurityError(
                        f"Client certificate issuer '{cert_id.issuer_dn}' is not authorized "
                        f"for principal '{binding.principal_id}'"
                    )
            return binding


def _attenuate_delegated_agents(
    base_agents: tuple[str, ...],
    grant_agents: tuple[str, ...],
) -> tuple[str, ...]:
    """Resolve effective allowed_agents for a verified delegation grant.

    `base_agents` is the delegatee's own allowlist and `grant_agents` is the
    delegator-authorized grant allowlist (validated against the delegator and any
    parent grant chain in `DelegationRegistry.register_grant()`).

    - Empty `grant_agents` yields `()` (deny-all, never unrestricted).
    - A wildcard (`"*"`) grant never widens a restricted delegatee to `"*"`.
    - Explicit `grant_agents` applies the delegated agents so a delegatee
      (e.g. `bob`) can legitimately act as the delegator (e.g. `alice`) when
      authorized by a valid grant.
    """
    if not grant_agents:
        return ()
    if "*" in grant_agents:
        if not base_agents:
            return ()
        return ("*",) if "*" in base_agents else tuple(dict.fromkeys(base_agents))
    return tuple(dict.fromkeys(grant_agents))


def resolve_http_caller_context(
    *,
    headers: dict[str, str],
    expected_token: str | None = None,
    remote_addr: str = "127.0.0.1",
    token_principals: Mapping[str, Any] | None = None,
    delegation_registry: DelegationRegistry | None = None,
    client_cert: CertificateIdentity | None = None,
    cert_registry: MTLSPrincipalRegistry | None = None,
    require_client_cert: bool = False,
    enforce_strict_shared_token: bool = False,
    allow_unauthenticated_loopback: bool = False,
    token_pubkey_pem: bytes | None = None,
    token_hmac_secret: bytes | None = None,
    expected_token_issuer: str | None = None,
    expected_token_audience: str | None = None,
    revocation_registry: CredentialRevocationRegistry | None = None,
) -> CallerContext:
    """Resolve caller context from HTTP headers, strictly verifying credentials and delegation."""
    auth_header = headers.get("authorization", "").strip()
    client_identity = headers.get("x-actentra-identity", "").strip()
    header_delegated_by = headers.get("x-actentra-delegated-by", "").strip() or None
    header_parent = headers.get("x-actentra-parent", "").strip() or None
    header_grant_id = headers.get("x-actentra-delegation-grant", "").strip() or None
    header_audience = headers.get("x-actentra-audience", "").strip() or None

    claimed_delegation = header_delegated_by or header_parent
    reg = delegation_registry or get_default_delegation_registry()
    rev_reg = revocation_registry or get_default_revocation_registry()
    has_server_auth = bool(
        (expected_token and expected_token.strip())
        or (token_principals is not None and len(token_principals) > 0)
        or token_pubkey_pem is not None
        or token_hmac_secret is not None
    )

    # 0. Validate transport-layer mTLS identity if required or present
    cert_binding: CertificatePrincipalBinding | None = None
    if require_client_cert and client_cert is None:
        raise IdentitySecurityError("Mutual TLS client certificate required and none was provided")
    if client_cert is not None:
        if not client_cert.is_currently_valid():
            raise IdentitySecurityError(
                f"Client certificate '{client_cert.sha256_fingerprint}' is expired or not yet valid"
            )
        if cert_registry is not None:
            cert_binding = cert_registry.resolve_certificate(client_cert)

    def _bind_transport_identity(ctx: CallerContext) -> CallerContext:
        """Bind application CallerContext strictly to validated mTLS CertificatePrincipalBinding."""
        if client_cert is None:
            return ctx
        if cert_binding is not None:
            auth_pid = ctx.authenticated_principal_id or ctx.principal_id
            if auth_pid.lower() != cert_binding.principal_id.lower():
                raise IdentitySecurityError(
                    f"mTLS identity binding mismatch: client certificate belongs to "
                    f"'{cert_binding.principal_id}', but Bearer token belongs to '{auth_pid}'"
                )
            # Attenuate scopes & allowed_agents to intersection of token and cert binding
            if "*" in cert_binding.scopes:
                bound_scopes = ctx.scopes
            elif "*" in ctx.scopes:
                bound_scopes = cert_binding.scopes
            else:
                bound_scopes = tuple(s for s in ctx.scopes if s in cert_binding.scopes)

            if "*" in cert_binding.allowed_agents:
                bound_agents = ctx.allowed_agents
            elif "*" in ctx.allowed_agents:
                bound_agents = cert_binding.allowed_agents
            else:
                cert_ag_low = {a.lower() for a in cert_binding.allowed_agents}
                bound_agents = tuple(a for a in ctx.allowed_agents if a.lower() in cert_ag_low)

            if (
                cert_binding.tenant_id != DEFAULT_TENANT_ID
                and ctx.tenant_id != DEFAULT_TENANT_ID
                and cert_binding.tenant_id != ctx.tenant_id
            ):
                raise IdentitySecurityError(
                    f"mTLS tenant mismatch: certificate bound to '{cert_binding.tenant_id}' "
                    f"but token bound to '{ctx.tenant_id}'"
                )
            if (
                cert_binding.org_id is not None
                and ctx.org_id is not None
                and cert_binding.org_id != ctx.org_id
            ):
                raise IdentitySecurityError(
                    f"mTLS org mismatch: certificate bound to '{cert_binding.org_id}' "
                    f"but token bound to '{ctx.org_id}'"
                )
            bound_tenant = (
                cert_binding.tenant_id
                if cert_binding.tenant_id != DEFAULT_TENANT_ID
                else ctx.tenant_id
            )
            return CallerContext(
                principal_type=ctx.principal_type,
                principal_id=cert_binding.principal_id,
                authenticated=ctx.authenticated,
                trust_domain=cert_binding.trust_domain,
                scopes=bound_scopes,
                allowed_agents=bound_agents,
                delegated_by=ctx.delegated_by,
                delegation_grant_id=ctx.delegation_grant_id,
                claimed_identity=ctx.claimed_identity,
                authenticated_principal_id=cert_binding.principal_id,
                delegation_grant=ctx.delegation_grant,
                audience=ctx.audience,
                credential=ctx.credential,
                initiating_principal_id=ctx.initiating_principal_id,
                session_id=ctx.session_id,
                tenant_id=bound_tenant,
                org_id=cert_binding.org_id or ctx.org_id,
                team_id=ctx.team_id,
                app_id=ctx.app_id,
                roles=ctx.roles,
            )
        return ctx

    # 1. Process Bearer token if presented
    if auth_header.startswith("Bearer "):
        token = auth_header[len("Bearer ") :].strip()
        if not token:
            raise IdentitySecurityError("Bearer token cannot be empty")

        if token.startswith("act1.") and (
            token_pubkey_pem is not None or token_hmac_secret is not None
        ):
            ctx = verify_signed_principal_token(
                token,
                pubkey_pem=token_pubkey_pem,
                hmac_secret=token_hmac_secret,
                expected_issuer=expected_token_issuer,
                expected_audience=expected_token_audience,
                revocation_registry=rev_reg,
            )
            if client_identity and not ctx.is_agent_allowed(client_identity):
                raise IdentitySecurityError(
                    f"Conflicting identity claim: authenticated principal '{ctx.principal_id}' "
                    f"cannot assert identity '{client_identity}'"
                )
            return _bind_transport_identity(ctx)

        # When server authentication is configured, token MUST match server config
        if has_server_auth:
            # Check configured token_principals mapping using constant-time matching
            matched_entry = None
            if token_principals:
                for cand_tok, entry in token_principals.items():
                    if hmac.compare_digest(token, str(cand_tok)):
                        matched_entry = entry
                        break

            if matched_entry is not None:
                mapped = matched_entry
                if isinstance(mapped, dict):
                    if mapped.get("revoked"):
                        raise IdentitySecurityError("Bearer token has been revoked")
                    exp = mapped.get("expires_at")
                    if exp is not None and time.time() > float(exp):
                        raise IdentitySecurityError("Bearer token has expired")
                    req_fp = mapped.get("cert_fingerprint")
                    if req_fp is not None:
                        if client_cert is None:
                            raise IdentitySecurityError(
                                "Token requires mTLS client certificate"
                            )
                        if _normalize_fingerprint(str(req_fp)) != client_cert.sha256_fingerprint:
                            raise IdentitySecurityError(
                                "mTLS identity binding mismatch: certificate fingerprint does "
                                "not match token principal binding"
                            )
                    req_uri = mapped.get("san_uri")
                    if req_uri is not None and (
                        client_cert is None or str(req_uri) not in client_cert.san_uris
                    ):
                        raise IdentitySecurityError(
                            "mTLS identity binding mismatch: certificate SAN URI does not "
                            "match token principal binding"
                        )

                if isinstance(mapped, CallerContext):
                    ctx = mapped
                elif isinstance(mapped, str):
                    ctx = CallerContext(
                        principal_type=PrincipalType.AUTHENTICATED_AGENT,
                        principal_id=mapped,
                        authenticated=True,
                        trust_domain="gateway_agent",
                        scopes=DEFAULT_AGENT_SCOPES,
                        allowed_agents=(mapped,),
                        delegated_by=None,
                        authenticated_principal_id=mapped,
                    )
                elif isinstance(mapped, dict):
                    p_type = PrincipalType(
                        mapped.get("principal_type", PrincipalType.AUTHENTICATED_AGENT)
                    )
                    p_id = mapped.get("principal_id", f"agent@{remote_addr}")
                    raw_scopes = mapped.get("scopes", DEFAULT_AGENT_SCOPES)
                    scopes_tuple = (
                        tuple(raw_scopes) if isinstance(raw_scopes, (list, tuple)) else ()
                    )
                    allowed = mapped.get("allowed_agents")
                    allowed_tuple = (
                        tuple(allowed) if isinstance(allowed, (list, tuple)) else (p_id,)
                    )
                    cfg_delegated_by = mapped.get("delegated_by")

                    # If delegation is configured in token_principals, validate parent attenuation
                    if cfg_delegated_by:
                        parent_info = _find_parent_in_principals(
                            cfg_delegated_by, token_principals or {}
                        )
                        if parent_info is not None:
                            parent_scopes, parent_allowed = parent_info
                            if "*" not in parent_scopes:
                                for sc in scopes_tuple:
                                    if sc not in parent_scopes:
                                        raise IdentitySecurityError(
                                            f"Delegation scope violation: child '{p_id}' has scope "
                                            f"'{sc}' which exceeds parent '{cfg_delegated_by}'"
                                        )
                            if "*" not in parent_allowed:
                                for ag in allowed_tuple:
                                    if ag.lower() != p_id.lower() and ag.lower() not in (
                                        pa.lower() for pa in parent_allowed
                                    ):
                                        raise IdentitySecurityError(
                                            f"Delegation agent violation: child '{p_id}' has "
                                            f"allowed agent '{ag}' not authorized for parent "
                                            f"'{cfg_delegated_by}'"
                                        )

                        # Auto-register configured delegation grant in registry
                        grant_id = f"cfg-grant-{p_id}-{cfg_delegated_by}"
                        reg.register_grant_direct(
                            DelegationGrant(
                                grant_id=grant_id,
                                delegator_id=cfg_delegated_by,
                                delegatee_id=p_id,
                                allowed_agents=allowed_tuple,
                                scopes=scopes_tuple,
                                issuer="system_config",
                                version=1,
                            )
                        )

                    ctx = CallerContext(
                        principal_type=p_type,
                        principal_id=p_id,
                        authenticated=bool(mapped.get("authenticated", True)),
                        trust_domain=mapped.get("trust_domain", "gateway_agent"),
                        scopes=scopes_tuple,
                        allowed_agents=allowed_tuple,
                        delegated_by=cfg_delegated_by,
                        authenticated_principal_id=p_id,
                        tenant_id=normalize_tenant_id(mapped.get("tenant_id")),
                        org_id=str(mapped["org_id"]) if mapped.get("org_id") else None,
                        team_id=str(mapped["team_id"]) if mapped.get("team_id") else None,
                        app_id=str(mapped["app_id"]) if mapped.get("app_id") else None,
                        roles=tuple(
                            str(r).strip().lower()
                            for r in mapped.get("roles", ())
                            if str(r).strip()
                        ),
                    )
                else:
                    raise IdentitySecurityError("Invalid token principal mapping configuration")

                # Validate caller-supplied delegation headers against authenticated context
                if claimed_delegation or header_grant_id:
                    if ctx.delegated_by:
                        if (
                            claimed_delegation
                            and ctx.delegated_by.lower() != claimed_delegation.lower()
                        ):
                            raise IdentitySecurityError(
                                f"Conflicting delegation: header asserts '{claimed_delegation}' "
                                f"but principal is configured with delegator '{ctx.delegated_by}'"
                            )
                        if header_grant_id:
                            grant = reg.validate_grant_binding(
                                header_grant_id,
                                authenticated_delegatee_id=ctx.authenticated_identity,
                                authenticated_delegator_id=ctx.delegated_by,
                                audience=header_audience,
                                expected_tenant_id=ctx.tenant_id,
                            )
                            effective_grant_scopes = tuple(
                                dict.fromkeys(s for s in ctx.scopes if grant.has_scope(s))
                            )
                            new_allowed = _attenuate_delegated_agents(
                                ctx.allowed_agents, tuple(grant.allowed_agents)
                            )
                            ctx = CallerContext(
                                principal_type=PrincipalType.DELEGATED_AGENT,
                                principal_id=ctx.principal_id,
                                authenticated=True,
                                trust_domain=ctx.trust_domain,
                                scopes=effective_grant_scopes,
                                allowed_agents=new_allowed,
                                delegated_by=grant.delegator_id,
                                delegation_grant_id=grant.grant_id,
                                claimed_identity=client_identity or None,
                                authenticated_principal_id=ctx.authenticated_identity,
                                delegation_grant=grant,
                                audience=header_audience,
                                tenant_id=ctx.tenant_id,
                                org_id=ctx.org_id,
                                team_id=ctx.team_id,
                                app_id=ctx.app_id,
                                roles=ctx.roles,
                            )
                    else:
                        # Dynamic delegation: strictly validate grant binding
                        if header_grant_id:
                            grant = reg.validate_grant_binding(
                                header_grant_id,
                                authenticated_delegatee_id=ctx.authenticated_identity,
                                authenticated_delegator_id=claimed_delegation,
                                audience=header_audience,
                                expected_tenant_id=ctx.tenant_id,
                            )
                        else:
                            active_grant = reg.find_active_grant(
                                delegator_id=claimed_delegation or "",
                                delegatee_id=ctx.authenticated_identity,
                                audience=header_audience,
                            )
                            if active_grant is None:
                                raise IdentitySecurityError(
                                    f"Unauthorized caller-supplied delegation: "
                                    f"'{ctx.authenticated_identity}' is not an authorized "
                                    f"delegate of '{claimed_delegation}'"
                                )
                            grant = reg.validate_grant_binding(
                                active_grant,
                                authenticated_delegatee_id=ctx.authenticated_identity,
                                authenticated_delegator_id=claimed_delegation,
                                audience=header_audience,
                                expected_tenant_id=ctx.tenant_id,
                            )

                        # Scope & agent attenuation: intersect caller & grant allowed_agents
                        effective_grant_scopes = tuple(
                            dict.fromkeys(s for s in ctx.scopes if grant.has_scope(s))
                        )
                        new_allowed = _attenuate_delegated_agents(
                            ctx.allowed_agents, tuple(grant.allowed_agents)
                        )
                        ctx = CallerContext(
                            principal_type=PrincipalType.DELEGATED_AGENT,
                            principal_id=ctx.principal_id,
                            authenticated=True,
                            trust_domain=ctx.trust_domain,
                            scopes=effective_grant_scopes,
                            allowed_agents=new_allowed,
                            delegated_by=grant.delegator_id,
                            delegation_grant_id=grant.grant_id,
                            claimed_identity=client_identity or None,
                            authenticated_principal_id=ctx.authenticated_identity,
                            delegation_grant=grant,
                            audience=header_audience,
                            tenant_id=ctx.tenant_id,
                            org_id=ctx.org_id,
                            team_id=ctx.team_id,
                            app_id=ctx.app_id,
                            roles=ctx.roles,
                        )

                if client_identity and not ctx.is_agent_allowed(client_identity):
                    raise IdentitySecurityError(
                        f"Conflicting identity claim: authenticated principal '{ctx.principal_id}' "
                        f"cannot assert identity '{client_identity}'"
                    )
                return _bind_transport_identity(ctx)

            # Check configured shared expected_token using constant-time comparison
            if expected_token and hmac.compare_digest(token, expected_token):
                if cert_binding is not None:
                    # Bind shared token strictly to the authenticated mTLS cert principal
                    if client_identity and not (
                        "*" in cert_binding.allowed_agents
                        or client_identity.lower()
                        in {a.lower() for a in cert_binding.allowed_agents}
                    ):
                        raise IdentitySecurityError(
                            f"Conflicting identity claim: cert principal "
                            f"'{cert_binding.principal_id}' cannot assert '{client_identity}'"
                        )
                    return CallerContext(
                        principal_type=cert_binding.principal_type,
                        principal_id=cert_binding.principal_id,
                        authenticated=True,
                        trust_domain=cert_binding.trust_domain,
                        scopes=cert_binding.scopes,
                        allowed_agents=cert_binding.allowed_agents,
                        claimed_identity=client_identity or None,
                        authenticated_principal_id=cert_binding.principal_id,
                        tenant_id=cert_binding.tenant_id,
                        org_id=cert_binding.org_id,
                    )
                if enforce_strict_shared_token:
                    fixed_pid = "shared-gateway-operator"
                    if claimed_delegation:
                        raise IdentitySecurityError(
                            "Shared bearer token cannot assert caller-supplied delegation "
                            f"'{claimed_delegation}' in remote/strict mode"
                        )
                    if client_identity and client_identity.lower() != fixed_pid:
                        raise IdentitySecurityError(
                            "Shared bearer token cannot impersonate distinct principal "
                            f"'{client_identity}' in remote/strict mode"
                        )
                    return CallerContext(
                        principal_type=PrincipalType.AUTHENTICATED_OPERATOR,
                        principal_id=fixed_pid,
                        authenticated=True,
                        trust_domain="gateway_operator",
                        scopes=DEFAULT_OPERATOR_SCOPES,
                        allowed_agents=("*",),
                        claimed_identity=client_identity or None,
                        authenticated_principal_id=fixed_pid,
                    )
                return CallerContext(
                    principal_type=PrincipalType.AUTHENTICATED_OPERATOR,
                    principal_id=client_identity or f"token-operator@{remote_addr}",
                    authenticated=True,
                    trust_domain="gateway_operator",
                    scopes=DEFAULT_OPERATOR_SCOPES,
                    allowed_agents=("*",),
                    claimed_identity=client_identity or None,
                    authenticated_principal_id=client_identity or f"token-operator@{remote_addr}",
                )

            # When server authentication is configured, any other token fails closed
            raise IdentitySecurityError(
                "Invalid or unauthorized bearer token: does not match configured "
                "authentication secret"
            )

        # When server authentication is NOT configured: development / loopback mode
        # Structured operator and approver tokens are NEVER permitted without server configuration
        if token.startswith("operator:"):
            raise IdentitySecurityError(
                "Structured operator tokens cannot grant operator privileges without "
                "server configuration"
            )
        if token.startswith("approver:"):
            raise IdentitySecurityError(
                "Structured approver tokens cannot grant approver privileges without "
                "server configuration"
            )

        # Development agent tokens (agent:<id>) are permitted ONLY on local loopback
        if token.startswith("agent:"):
            if remote_addr in ("127.0.0.1", "::1", "localhost"):
                agent_name = token[len("agent:") :].strip()
                if not agent_name:
                    raise IdentitySecurityError("Agent identity in bearer token cannot be empty")
                if agent_name.lower() in _RESERVED_SYSTEM_IDENTIFIERS:
                    raise IdentitySecurityError(
                        f"Cannot claim reserved system identity '{agent_name}'"
                    )

                # Caller-supplied delegation check: must be verified in registry with strict binding
                allowed_tuple = (agent_name,)
                active_delegator: str | None = None
                dev_grant_id: str | None = None
                matched_grant: DelegationGrant | None = None
                dev_scopes = DEFAULT_AGENT_SCOPES

                if claimed_delegation or header_grant_id:
                    if header_grant_id:
                        grant = reg.validate_grant_binding(
                            header_grant_id,
                            authenticated_delegatee_id=agent_name,
                            authenticated_delegator_id=claimed_delegation,
                            audience=header_audience,
                        )
                    else:
                        active_grant = reg.find_active_grant(
                            delegator_id=claimed_delegation or "",
                            delegatee_id=agent_name,
                            audience=header_audience,
                        )
                        if active_grant is None:
                            raise IdentitySecurityError(
                                f"Unauthorized caller-supplied delegation: '{agent_name}' "
                                f"is not an authorized delegate of '{claimed_delegation}'"
                            )
                        grant = reg.validate_grant_binding(
                            active_grant,
                            authenticated_delegatee_id=agent_name,
                            authenticated_delegator_id=claimed_delegation,
                            audience=header_audience,
                        )

                    allowed_tuple = _attenuate_delegated_agents(
                        allowed_tuple, tuple(grant.allowed_agents)
                    )
                    dev_scopes = tuple(
                        dict.fromkeys(s for s in DEFAULT_AGENT_SCOPES if grant.has_scope(s))
                    )
                    active_delegator = grant.delegator_id
                    dev_grant_id = grant.grant_id
                    matched_grant = grant

                ctx = CallerContext(
                    principal_type=(
                        PrincipalType.DELEGATED_AGENT
                        if active_delegator
                        else PrincipalType.AUTHENTICATED_AGENT
                    ),
                    principal_id=agent_name,
                    authenticated=True,
                    trust_domain="gateway_agent",
                    scopes=dev_scopes,
                    allowed_agents=allowed_tuple,
                    delegated_by=active_delegator,
                    delegation_grant_id=dev_grant_id,
                    claimed_identity=client_identity or None,
                    authenticated_principal_id=agent_name,
                    delegation_grant=matched_grant,
                    audience=header_audience,
                )
                if client_identity and not ctx.is_agent_allowed(client_identity):
                    raise IdentitySecurityError(
                        f"Conflicting identity claim: authenticated agent '{agent_name}' "
                        f"cannot assert identity '{client_identity}'"
                    )
                return ctx
            else:
                raise IdentitySecurityError(
                    "Remote callers cannot use development agent tokens without "
                    "server configuration"
                )

        raise IdentitySecurityError("Invalid or unrecognized authentication token")

    # 2. No Bearer token provided
    if claimed_delegation or header_grant_id:
        raise IdentitySecurityError("Unauthenticated caller cannot assert delegated authority")

    # Pure mTLS certificate authentication (when no server Bearer token is configured)
    if cert_binding is not None and not has_server_auth:
        if client_identity and not (
            "*" in cert_binding.allowed_agents
            or client_identity.lower() in {a.lower() for a in cert_binding.allowed_agents}
        ):
            raise IdentitySecurityError(
                f"Conflicting identity claim: cert principal '{cert_binding.principal_id}' "
                f"cannot assert identity '{client_identity}'"
            )
        return CallerContext(
            principal_type=cert_binding.principal_type,
            principal_id=cert_binding.principal_id,
            authenticated=True,
            trust_domain=cert_binding.trust_domain,
            scopes=cert_binding.scopes,
            allowed_agents=cert_binding.allowed_agents,
            claimed_identity=client_identity or None,
            authenticated_principal_id=cert_binding.principal_id,
            tenant_id=cert_binding.tenant_id,
            org_id=cert_binding.org_id,
        )

    # In loopback mode without expected_token: fail closed on privileged scopes unless
    # unsafe dev override is explicitly enabled.
    if remote_addr in ("127.0.0.1", "::1", "localhost"):
        if (
            client_identity
            and canonicalize_unicode(client_identity).strip().lower()
            in _RESERVED_SYSTEM_IDENTIFIERS
        ):
            raise IdentitySecurityError(
                f"Reserved system identifier '{client_identity}' cannot be claimed "
                "without authentication"
            )
        if allow_unauthenticated_loopback and not has_server_auth:
            return CallerContext(
                principal_type=PrincipalType.LOCAL_PROCESS,
                principal_id=client_identity or f"loopback-dev@{remote_addr}",
                authenticated=True,
                trust_domain="local_loopback_dev",
                scopes=DEFAULT_UNSAFE_DEV_LOOPBACK_SCOPES,
                allowed_agents=("*",),
                claimed_identity=client_identity or None,
                authenticated_principal_id=client_identity or f"loopback-dev@{remote_addr}",
            )
        loop_scopes = (
            DEFAULT_LOOPBACK_SCOPES
            if not has_server_auth
            else ("crossings:propose", "crossings:read")
        )
        return CallerContext(
            principal_type=PrincipalType.UNAUTHENTICATED_CALLER,
            principal_id=client_identity or f"loopback@{remote_addr}",
            authenticated=False,
            trust_domain="local_loopback",
            scopes=loop_scopes,
            allowed_agents=(),
            claimed_identity=client_identity or None,
            authenticated_principal_id=None,
        )

    return CallerContext(
        principal_type=PrincipalType.UNAUTHENTICATED_CALLER,
        principal_id=client_identity or f"anonymous@{remote_addr}",
        authenticated=False,
        trust_domain="untrusted_network",
        scopes=(),
        allowed_agents=(),
        claimed_identity=client_identity or None,
        authenticated_principal_id=None,
    )


def verify_oidc_jwt_rs256(
    token: str,
    *,
    rsa_pubkey_pem: bytes,
    expected_issuer: str,
    expected_audience: str,
    tenant_claim: str = "tenant_id",
    roles_claim: str = "roles",
    principal_type: PrincipalType = PrincipalType.HUMAN_OPERATOR,
    revocation_registry: CredentialRevocationRegistry | None = None,
    at_time: float | None = None,
    clock_skew_seconds: float = 30.0,
) -> CallerContext:
    """Verify an RS256 OIDC/JWT bearer token offline against a trusted RSA public key PEM.

    Validates cryptographic RS256 signature, issuer, audience, exp/nbf claims,
    non-reserved subject, tenant binding, and credential revocation.
    """
    parts = token.strip().split(".")
    if len(parts) != 3:
        raise IdentitySecurityError("Malformed JWT: expected 3 segments")
    try:
        header = json.loads(_b64url_decode(parts[0]).decode("utf-8"))
        claims = json.loads(_b64url_decode(parts[1]).decode("utf-8"))
        sig = _b64url_decode(parts[2])
    except Exception as exc:
        raise IdentitySecurityError(f"Malformed JWT payload: {exc}") from exc

    if not isinstance(header, dict) or header.get("alg") != "RS256":
        raise IdentitySecurityError(f"Unsupported JWT algorithm: {header.get('alg')!r}")
    if not isinstance(claims, dict):
        raise IdentitySecurityError("JWT claims must be a JSON object")

    try:
        pub = load_pem_public_key(rsa_pubkey_pem)
    except Exception as exc:
        raise IdentitySecurityError(f"Failed to load RSA public key: {exc}") from exc
    if not isinstance(pub, RSAPublicKey):
        raise IdentitySecurityError("OIDC verification key must be an RSA public key")

    signing_input = f"{parts[0]}.{parts[1]}".encode("ascii")
    try:
        pub.verify(sig, signing_input, padding.PKCS1v15(), hashes.SHA256())
    except InvalidSignature as exc:
        raise IdentitySecurityError("OIDC JWT signature invalid") from exc

    now = at_time if at_time is not None else time.time()
    iss = str(claims.get("iss", "")).strip()
    if not iss or iss != expected_issuer.strip():
        raise IdentitySecurityError(
            f"OIDC issuer mismatch: expected '{expected_issuer}', got '{iss}'"
        )

    aud = claims.get("aud")
    aud_ok = (isinstance(aud, str) and aud == expected_audience) or (
        isinstance(aud, list) and expected_audience in aud
    )
    if not aud_ok:
        raise IdentitySecurityError(
            f"OIDC audience mismatch: expected '{expected_audience}', got '{aud}'"
        )

    exp = claims.get("exp")
    if not isinstance(exp, (int, float)) or now > float(exp) + clock_skew_seconds:
        raise IdentitySecurityError("OIDC JWT is expired or missing numeric exp")

    nbf = claims.get("nbf")
    if nbf is not None and (
        not isinstance(nbf, (int, float)) or now + clock_skew_seconds < float(nbf)
    ):
        raise IdentitySecurityError("OIDC JWT is not yet valid (nbf)")

    sub = str(claims.get("sub", "")).strip()
    if not sub or sub.lower() in _RESERVED_SYSTEM_IDENTIFIERS:
        raise IdentitySecurityError("Invalid or reserved OIDC subject")

    raw_tenant = claims.get(tenant_claim)
    tenant_id = normalize_tenant_id(str(raw_tenant) if raw_tenant is not None else None)
    raw_roles = claims.get(roles_claim) or ()
    roles_tuple = (
        tuple(str(r).strip().lower() for r in raw_roles if str(r).strip())
        if isinstance(raw_roles, (list, tuple))
        else ()
    )
    raw_scopes = claims.get("scope")
    if isinstance(raw_scopes, str):
        scopes_tuple = tuple(s for s in raw_scopes.split() if s)
    elif isinstance(claims.get("scopes"), (list, tuple)):
        scopes_tuple = tuple(str(s) for s in claims["scopes"] if str(s))
    else:
        scopes_tuple = ()

    jti = str(claims.get("jti") or f"oidc:{sub}:{int(exp)}")
    iat = float(claims["iat"]) if isinstance(claims.get("iat"), (int, float)) else now
    cred = CredentialMetadata(
        auth_method="oidc_jwt_rs256",
        issuer=iss,
        credential_id=jti,
        issued_at=iat,
        expires_at=float(exp),
        assurance_level=AuthAssuranceLevel.SIGNED_TOKEN,
        is_local_dev=False,
    )
    ctx = CallerContext(
        principal_type=principal_type,
        principal_id=sub,
        authenticated=True,
        trust_domain=f"oidc:{iss}",
        scopes=scopes_tuple,
        allowed_agents=(sub,) if principal_type == PrincipalType.AUTHENTICATED_AGENT else ("*",),
        authenticated_principal_id=sub,
        audience=expected_audience,
        credential=cred,
        initiating_principal_id=sub,
        tenant_id=tenant_id,
        roles=roles_tuple,
    )
    ctx.validate_lifecycle(
        revocation_registry=revocation_registry,
        at_time=now,
        allow_local_dev=False,
        expected_issuer=expected_issuer,
    )
    return ctx
