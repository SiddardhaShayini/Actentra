"""Canonical provenance integrity and origin verification for Actentra (Phase 4)."""

from __future__ import annotations

import hashlib
import uuid
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from enum import StrEnum
from typing import TYPE_CHECKING, Any, Literal

from actentra_core.canonicalize import canonicalize_unicode, hash_canonical
from actentra_core.envelope import ProvenanceItem

if TYPE_CHECKING:
    from actentra_core.identity import CallerContext

PROVENANCE_VERSION = "1"
MAX_PROVENANCE_ITEMS = 64
MAX_PROVENANCE_DEPTH = 16
MAX_PARENT_IDS = 16

_UNSET = object()


class ProvenanceError(ValueError):
    """Raised when provenance fails integrity, origin, or bounds validation."""


class ProvenanceOriginType(StrEnum):
    """Canonical origin classification for action inputs and referenced data."""

    USER_INPUT = "user_input"
    APP_INPUT = "app_input"
    INTERNAL_SYSTEM = "internal_system"
    EXTERNAL_API = "external_api"
    RETRIEVED_DOCUMENT = "retrieved_document"
    TOOL_OUTPUT = "tool_output"
    AGENT_OUTPUT = "agent_output"
    UNTRUSTED_EXTERNAL = "untrusted_external"
    UNKNOWN = "unknown"


TRUSTED_CAPABLE_ORIGINS: frozenset[ProvenanceOriginType] = frozenset(
    {
        ProvenanceOriginType.USER_INPUT,
        ProvenanceOriginType.APP_INPUT,
        ProvenanceOriginType.INTERNAL_SYSTEM,
    }
)

UNTRUSTED_DEFAULT_ORIGINS: frozenset[ProvenanceOriginType] = frozenset(
    {
        ProvenanceOriginType.EXTERNAL_API,
        ProvenanceOriginType.RETRIEVED_DOCUMENT,
        ProvenanceOriginType.TOOL_OUTPUT,
        ProvenanceOriginType.AGENT_OUTPUT,
        ProvenanceOriginType.UNTRUSTED_EXTERNAL,
    }
)


def compute_content_digest(data: Any) -> str:
    """Compute a deterministic SHA-256 digest without storing sensitive raw data."""
    if isinstance(data, bytes):
        return f"sha256:{hashlib.sha256(data).hexdigest()}"
    if isinstance(data, str):
        norm = canonicalize_unicode(data, allow_newlines=True).encode("utf-8")
        return f"sha256:{hashlib.sha256(norm).hexdigest()}"
    return hash_canonical(data)


def compute_provenance_digest(items: Sequence[ProvenanceItem]) -> str:
    """Compute canonical SHA-256 digest over a sequence of ProvenanceItem records."""
    payload = [item.to_canonical_dict() for item in items]
    return hash_canonical(payload)


def build_provenance_item(
    *,
    source: str,
    origin_type: ProvenanceOriginType | str = ProvenanceOriginType.UNKNOWN,
    trust: Literal["trusted", "untrusted", "unknown"] | None = None,
    content: Any = _UNSET,
    content_digest: str | None = None,
    verified: bool = False,
    issuer: str | None = None,
    parent_ids: Sequence[str] = (),
    transformation: str | None = None,
    item_id: str | None = None,
    strict: bool = False,
) -> ProvenanceItem:
    """Build a canonical ProvenanceItem, preventing self-asserted trusted provenance.

    ``trust="trusted"`` is permitted ONLY when ``verified=True``, a non-empty
    ``issuer`` is present, and ``origin_type`` is in ``TRUSTED_CAPABLE_ORIGINS``.
    Otherwise, ``trusted`` is downgraded to ``unknown`` (or raises ``ProvenanceError``
    if ``strict=True``).
    """
    clean_source = canonicalize_unicode(source).strip()
    if not clean_source:
        raise ProvenanceError("Provenance source must be non-empty")

    try:
        origin_enum = ProvenanceOriginType(str(origin_type).strip().lower())
    except ValueError as exc:
        raise ProvenanceError(f"Unknown provenance origin_type: {origin_type!r}") from exc

    parents = tuple(canonicalize_unicode(p).strip() for p in parent_ids if str(p).strip())
    if len(parents) > MAX_PARENT_IDS:
        raise ProvenanceError(f"Provenance parent_ids exceeds max {MAX_PARENT_IDS}")

    eff_digest = content_digest
    if content is not _UNSET:
        computed = compute_content_digest(content)
        if eff_digest is not None and eff_digest != computed:
            raise ProvenanceError("Provided content_digest does not match content")
        eff_digest = computed

    clean_issuer = canonicalize_unicode(issuer).strip() if issuer else None

    if trust is None:
        if origin_enum in TRUSTED_CAPABLE_ORIGINS and verified and clean_issuer:
            eff_trust: Literal["trusted", "untrusted", "unknown"] = "trusted"
        elif origin_enum in UNTRUSTED_DEFAULT_ORIGINS:
            eff_trust = "untrusted"
        else:
            eff_trust = "unknown"
    else:
        eff_trust = trust

    if (
        eff_trust == "trusted"
        and (not verified or not clean_issuer or origin_enum not in TRUSTED_CAPABLE_ORIGINS)
    ):
        if strict:
            raise ProvenanceError(
                "Cannot assert trust='trusted' without verified origin, issuer, and "
                "trusted-capable origin_type"
            )
        eff_trust = "unknown"
        verified = False

    return ProvenanceItem(
        source=clean_source,
        trust=eff_trust,
        origin_type=origin_enum.value,
        content_digest=eff_digest,
        verified=bool(verified),
        issuer=clean_issuer,
        parent_ids=parents,
        transformation=canonicalize_unicode(transformation).strip() if transformation else None,
        item_id=item_id or f"prov-{uuid.uuid4().hex[:12]}",
        provenance_version=PROVENANCE_VERSION,
    )


def verify_provenance_item_integrity(
    item: ProvenanceItem,
    *,
    content: Any = _UNSET,
) -> tuple[bool, str]:
    """Verify structural, origin, and optional content-digest integrity of a ProvenanceItem."""
    if not item.source or not item.source.strip():
        return False, "Missing provenance source"
    if len(item.parent_ids) > MAX_PARENT_IDS:
        return False, f"parent_ids exceeds maximum of {MAX_PARENT_IDS}"
    try:
        origin_enum = ProvenanceOriginType(item.origin_type)
    except ValueError:
        return False, f"Invalid origin_type: {item.origin_type!r}"

    if item.trust == "trusted" and (
        not item.verified or not item.issuer or origin_enum not in TRUSTED_CAPABLE_ORIGINS
    ):
        return False, "Unverified or non-trusted-origin item cannot carry trust='trusted'"

    if content is not _UNSET:
        if not item.content_digest:
            return False, "Missing content_digest for content verification"
        if compute_content_digest(content) != item.content_digest:
            return False, "Content digest mismatch: data was tampered"

    return True, "Provenance item valid"


def validate_provenance_chain(
    items: Sequence[ProvenanceItem],
    *,
    max_items: int = MAX_PROVENANCE_ITEMS,
    max_depth: int = MAX_PROVENANCE_DEPTH,
) -> None:
    """Enforce bounded size, bounded depth, and acyclicity across a provenance graph."""
    if len(items) > max_items:
        raise ProvenanceError(f"Provenance item count {len(items)} exceeds limit {max_items}")

    by_id: dict[str, ProvenanceItem] = {}
    for item in items:
        if len(item.parent_ids) > MAX_PARENT_IDS:
            raise ProvenanceError(f"Provenance parent_ids exceeds limit {MAX_PARENT_IDS}")
        if item.item_id:
            by_id[item.item_id] = item

    def _depth(iid: str, visiting: set[str]) -> int:
        if iid in visiting:
            raise ProvenanceError(f"Cyclic provenance parent reference detected at {iid!r}")
        node = by_id.get(iid)
        if node is None or not node.parent_ids:
            return 1
        visiting.add(iid)
        max_p = max(_depth(pid, visiting) for pid in node.parent_ids)
        visiting.remove(iid)
        return 1 + max_p

    for iid in by_id:
        d = _depth(iid, set())
        if d > max_depth:
            raise ProvenanceError(f"Provenance depth {d} exceeds limit {max_depth}")


def sanitize_caller_provenance(
    items: Sequence[ProvenanceItem],
    *,
    allow_verified_trusted: bool = False,
) -> tuple[ProvenanceItem, ...]:
    """Downgrade unverified or caller-asserted 'trusted' provenance to 'unknown'."""
    validate_provenance_chain(items)
    sanitized: list[ProvenanceItem] = []
    for item in items:
        if item.trust == "trusted":
            ok, _ = verify_provenance_item_integrity(item)
            if not allow_verified_trusted or not ok:
                sanitized.append(
                    ProvenanceItem(
                        source=item.source,
                        trust="unknown",
                        origin_type=item.origin_type,
                        content_digest=item.content_digest,
                        verified=False,
                        issuer=item.issuer,
                        parent_ids=item.parent_ids,
                        transformation=item.transformation,
                        item_id=item.item_id,
                        provenance_version=item.provenance_version,
                    )
                )
                continue
        sanitized.append(item)
    return tuple(sanitized)


TAINT_ORDER: dict[str, int] = {"trusted": 0, "unknown": 1, "untrusted": 2}

SUPPORTED_TRANSFORMATIONS: frozenset[str] = frozenset(
    {
        "extract",
        "format",
        "filter",
        "aggregate",
        "summarize",
        "join",
        "serialize",
        "parse",
    }
)


def join_taint(*taints: str) -> Literal["trusted", "untrusted", "unknown"]:
    """Deterministic lattice join: untrusted > unknown > trusted; empty -> unknown."""
    if not taints:
        return "unknown"
    max_rank = -1
    for t in taints:
        rank = TAINT_ORDER.get(str(t).strip().lower(), 1)
        if rank > max_rank:
            max_rank = rank
    if max_rank >= 2:
        return "untrusted"
    if max_rank == 1:
        return "unknown"
    return "trusted"


def propagate_transform(
    inputs: Sequence[ProvenanceItem],
    *,
    transformation: str,
    source: str,
    origin_type: ProvenanceOriginType | str = ProvenanceOriginType.AGENT_OUTPUT,
    output_content: Any = _UNSET,
    issuer: str | None = None,
) -> ProvenanceItem:
    """Propagate provenance and taint deterministically through a transformation or aggregation."""
    clean_tf = canonicalize_unicode(transformation).strip().lower()
    if not clean_tf:
        raise ProvenanceError("Transformation name must be non-empty")
    clean_source = canonicalize_unicode(source).strip()
    if not clean_source:
        raise ProvenanceError("Output provenance source must be non-empty")

    validate_provenance_chain(inputs)

    try:
        origin_enum = ProvenanceOriginType(str(origin_type).strip().lower())
    except ValueError as exc:
        raise ProvenanceError(f"Unknown provenance origin_type: {origin_type!r}") from exc

    if not inputs:
        out_trust: Literal["trusted", "untrusted", "unknown"] = "unknown"
    else:
        out_trust = join_taint(*(item.trust for item in inputs))

    # Unsupported transformations or agent-generated outputs cannot produce trusted outputs
    if (
        clean_tf not in SUPPORTED_TRANSFORMATIONS
        or origin_enum == ProvenanceOriginType.AGENT_OUTPUT
        or origin_enum not in TRUSTED_CAPABLE_ORIGINS
    ) and out_trust == "trusted":
        out_trust = "unknown"

    parent_ids = tuple(item.item_id for item in inputs if item.item_id)[:MAX_PARENT_IDS]
    digest = compute_content_digest(output_content) if output_content is not _UNSET else None
    all_verified = bool(inputs) and all(item.verified for item in inputs)
    clean_issuer = canonicalize_unicode(issuer).strip() if issuer else None

    return ProvenanceItem(
        source=clean_source,
        trust=out_trust,
        origin_type=origin_enum.value,
        content_digest=digest,
        verified=all_verified and out_trust == "trusted" and bool(clean_issuer),
        issuer=clean_issuer,
        parent_ids=parent_ids,
        transformation=clean_tf,
        item_id=f"prov-{uuid.uuid4().hex[:12]}",
        provenance_version=PROVENANCE_VERSION,
    )


def tag_tool_output(
    *,
    tool: str,
    result: Any = _UNSET,
    source: str | None = None,
    trust: Literal["untrusted", "unknown"] = "untrusted",
    input_provenance: Sequence[ProvenanceItem] = (),
    issuer: str | None = None,
) -> ProvenanceItem:
    """Create a conservative ProvenanceItem for a tool execution output."""
    clean_tool = canonicalize_unicode(tool).strip().lower()
    if not clean_tool:
        raise ProvenanceError("Tool name must be non-empty")
    if trust not in ("untrusted", "unknown"):
        raise ProvenanceError("Tool output trust cannot be self-asserted as 'trusted'")

    validate_provenance_chain(input_provenance)
    eff_trust = (
        join_taint(trust, *(item.trust for item in input_provenance))
        if input_provenance
        else trust
    )
    if eff_trust == "trusted":
        eff_trust = "unknown"

    parent_ids = tuple(item.item_id for item in input_provenance if item.item_id)[:MAX_PARENT_IDS]
    digest = compute_content_digest(result) if result is not _UNSET else None
    return ProvenanceItem(
        source=source or f"tool_output:{clean_tool}",
        trust=eff_trust,
        origin_type=ProvenanceOriginType.TOOL_OUTPUT.value,
        content_digest=digest,
        verified=False,
        issuer=canonicalize_unicode(issuer).strip() if issuer else None,
        parent_ids=parent_ids,
        transformation="tool_output",
        item_id=f"prov-{uuid.uuid4().hex[:12]}",
        provenance_version=PROVENANCE_VERSION,
    )


@dataclass(frozen=True, slots=True)
class DeclassificationRecord:
    """Auditable record of an explicitly authorized provenance declassification."""

    record_id: str
    source_item_id: str | None
    from_trust: str
    to_trust: str
    actor_id: str
    reason: str
    ts: str
    resulting_item_id: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "record_id": self.record_id,
            "source_item_id": self.source_item_id,
            "from_trust": self.from_trust,
            "to_trust": self.to_trust,
            "actor_id": self.actor_id,
            "reason": self.reason,
            "ts": self.ts,
            "resulting_item_id": self.resulting_item_id,
        }


def declassify_provenance(
    item: ProvenanceItem,
    *,
    actor: CallerContext,
    reason: str,
    target_trust: Literal["trusted", "unknown"] = "unknown",
    issuer: str | None = None,
) -> tuple[ProvenanceItem, DeclassificationRecord]:
    """Explicitly declassify a ProvenanceItem with authorization and audit record."""
    if not actor.authenticated:
        raise ProvenanceError("Unauthenticated caller cannot declassify provenance")
    if not (actor.is_approver or actor.is_trusted_operator):
        raise ProvenanceError(
            f"Principal '{actor.authenticated_identity}' lacks approver/operator authority "
            "to declassify provenance"
        )
    if not (actor.is_trusted_operator or actor.has_scope("provenance:declassify")):
        raise ProvenanceError(
            f"Principal '{actor.authenticated_identity}' lacks scope 'provenance:declassify'"
        )
    clean_reason = canonicalize_unicode(reason).strip()
    if not clean_reason:
        raise ProvenanceError("Declassification requires a non-empty audit reason")
    if target_trust not in ("trusted", "unknown"):
        raise ProvenanceError(f"Invalid declassification target_trust: {target_trust!r}")

    new_id = f"prov-{uuid.uuid4().hex[:12]}"
    eff_issuer = issuer or actor.authenticated_identity
    new_item = ProvenanceItem(
        source=item.source,
        trust=target_trust,
        origin_type=(
            ProvenanceOriginType.INTERNAL_SYSTEM.value
            if target_trust == "trusted"
            else item.origin_type
        ),
        content_digest=item.content_digest,
        verified=target_trust == "trusted",
        issuer=eff_issuer,
        parent_ids=(item.item_id,) if item.item_id else (),
        transformation="declassify",
        item_id=new_id,
        provenance_version=PROVENANCE_VERSION,
    )
    record = DeclassificationRecord(
        record_id=f"declass-{uuid.uuid4().hex[:12]}",
        source_item_id=item.item_id,
        from_trust=item.trust,
        to_trust=target_trust,
        actor_id=actor.authenticated_identity,
        reason=clean_reason,
        ts=datetime.now(UTC).isoformat(timespec="milliseconds").replace("+00:00", "Z"),
        resulting_item_id=new_id,
    )
    return new_item, record
