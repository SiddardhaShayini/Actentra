# Actentra Provenance & Information-Flow Model (Phase 4)

## 1. Overview

Actentra's provenance and information-flow layer ensures that the deterministic security core never treats untrusted or unknown data as trusted merely because an agent processed, summarized, or reformatted it.

---

## 2. Canonical Provenance & Origin Categories

Defined in [envelope.py](file:///d:/Actentra/core/actentra_core/envelope.py) and [provenance.py](file:///d:/Actentra/core/actentra_core/provenance.py):

`ProvenanceOriginType` classifies origins:
- **Trusted-capable (only when `verified=True` and `issuer` is present):** `user_input`, `app_input`, `internal_system`.
- **Untrusted by default:** `external_api`, `retrieved_document`, `tool_output`, `agent_output`, `untrusted_external`.
- **Unknown:** `unknown`.

`ProvenanceItem` (`provenance_version="1"`) records `source`, `trust` (`"trusted" | "untrusted" | "unknown"`), `origin_type`, `content_digest` (SHA-256 without storing sensitive raw payloads), `verified`, `issuer`, `parent_ids`, `transformation`, and `item_id`.

### Conservative Invariants
1. **Empty/Missing Provenance is `"unknown"`:** `ActionEnvelope.max_taint` and `compute_approval_context_hash()` return `"unknown"` (never `"trusted"`) when `provenance` is empty.
2. **No Self-Asserted Trust:** `build_provenance_item()` and `sanitize_caller_provenance()` downgrade unverified or non-trusted-origin `trust="trusted"` claims to `"unknown"` (or raise `ProvenanceError` in `strict=True`).
3. **Bounded Graph:** Enforces `MAX_PROVENANCE_ITEMS = 64`, `MAX_PROVENANCE_DEPTH = 16`, `MAX_PARENT_IDS = 16`, and acyclicity (`validate_provenance_chain()`).
4. **Tamper Detection:** `verify_provenance_item_integrity()` checks `content_digest` against content and rejects unverified `trusted` items.

---

## 3. Information-Flow & Taint Propagation

- **Taint Lattice (`join_taint`):** `trusted (0) < unknown (1) < untrusted (2)`. Empty input joins to `"unknown"`.
- **Transformations (`propagate_transform`):**
  - Supported transformations (`extract`, `format`, `filter`, `aggregate`, `summarize`, `join`, `serialize`, `parse`) propagate `join_taint` over all inputs and record `parent_ids`.
  - **Agent summaries (`AGENT_OUTPUT`) and unsupported transformations** can never produce `trust="trusted"` (even from `trusted` inputs, they degrade conservatively to `"unknown"`).
- **Tool Outputs (`tag_tool_output`):** Preserves `origin_type="tool_output"`, `source`, `content_digest`, and conservative taint (`"untrusted"` or `"unknown"`, never `"trusted"`).
- **Session & Principal Sticky Taint:** `Boundary` propagates both `"untrusted"` and `"unknown"` session taints across subsequent calls in the session.

---

## 4. Explicit Auditable Declassification

`declassify_provenance(item, actor=..., reason=..., target_trust=...)` requires:
1. Authenticated `actor` with `is_approver` or `is_trusted_operator`.
2. `provenance:declassify` scope (or trusted operator wildcard).
3. Non-empty audit `reason`.
4. Produces a new `ProvenanceItem` (`transformation="declassify"`, `parent_ids=(item.item_id,)`) and a `DeclassificationRecord` for auditability.

---

## 5. Limitations & Non-Claims

- **Not a semantic prompt-injection detector:** Actentra enforces deterministic origin, taint, and policy rules; it does not claim to detect arbitrary semantic prompt injection inside natural language.
- **No covert-channel / full-program Python taint tracking:** Information flow is tracked at action/envelope/transformation boundaries, not across arbitrary Python variable assignments in Mode A.
