"""Structured developer-facing diagnostics and error codes for Actentra."""

from __future__ import annotations

from dataclasses import dataclass
from enum import StrEnum

from actentra_core.verdict import Decision, Verdict


class DiagnosticCategory(StrEnum):
    """High-level classification distinguishing policy decisions from infra/executor failures."""

    POLICY_DECISION = "policy_decision"
    POLICY_VALIDATION = "policy_validation"
    APPROVAL = "approval"
    POSTCONDITION = "postcondition"
    EXECUTOR = "executor"
    CANONICALIZATION = "canonicalization"
    IDENTITY = "identity"
    WARRANT = "warrant"
    RECEIPT_INTEGRITY = "receipt_integrity"
    MCP = "mcp"
    INFRASTRUCTURE = "infrastructure"


@dataclass(frozen=True, slots=True)
class DiagnosticInfo:
    """Actionable diagnostic payload attached to Actentra errors and CLI/MCP outputs."""

    error_code: str
    category: DiagnosticCategory
    component: str
    summary: str
    why: str
    next_step: str

    def to_dict(self) -> dict[str, str]:
        return {
            "error_code": self.error_code,
            "category": self.category.value,
            "component": self.component,
            "summary": self.summary,
            "why": self.why,
            "next_step": self.next_step,
        }


def classify_decision_block(decision: Decision) -> DiagnosticInfo:
    """Build a structured DiagnosticInfo for a blocked Decision without leaking secrets."""
    rule_id = decision.rule_id
    if rule_id == "mcp:tool-definition-changed":
        return DiagnosticInfo(
            error_code="ACTENTRA_MCP_TOOL_POISONED",
            category=DiagnosticCategory.MCP,
            component="MCPStdioProxy",
            summary=f"MCP tool blocked by schema pinning ({rule_id})",
            why=decision.reason,
            next_step=(
                "Inspect the downstream MCP server for unexpected tool definition changes "
                "and restart the proxy session only with a trusted server."
            ),
        )
    if decision.verdict == Verdict.ASK:
        return DiagnosticInfo(
            error_code="ACTENTRA_APPROVAL_REQUIRED",
            category=DiagnosticCategory.APPROVAL,
            component="PolicyEngine",
            summary=f"Action held pending explicit approval (rule={rule_id})",
            why=decision.reason,
            next_step=(
                f"Approve this exact action hash ({decision.canonical_hash[:24]}...) via "
                "`boundary.grant_approval(canonical_hash=...)`, pass an `approval_callback`, "
                "or run `actentra approvals resolve <crossing_id> --approve`."
            ),
        )
    if decision.verdict == Verdict.HOLD:
        return DiagnosticInfo(
            error_code="ACTENTRA_POLICY_HOLD",
            category=DiagnosticCategory.POLICY_DECISION,
            component="PolicyEngine",
            summary=f"Action placed on hold by policy (rule={rule_id})",
            why=decision.reason,
            next_step="Review the matching policy rule or defaults.verdict before retrying.",
        )
    if rule_id == "default":
        return DiagnosticInfo(
            error_code="ACTENTRA_POLICY_DEFAULT_DENY",
            category=DiagnosticCategory.POLICY_DECISION,
            component="PolicyEngine",
            summary="Action denied by fail-closed default policy (no rule matched)",
            why=decision.reason,
            next_step=(
                "Verify the canonical resource (e.g., via `path_resource(...)`) and test rule "
                "matching with `actentra dry-run -p <policy> -t <tool> -r <resource> -v <verb>`."
            ),
        )
    if rule_id.startswith("limit:"):
        return DiagnosticInfo(
            error_code="ACTENTRA_RATE_LIMIT_EXCEEDED",
            category=DiagnosticCategory.POLICY_DECISION,
            component="PolicyEngine",
            summary=f"Action denied by rate limit ({rule_id})",
            why=decision.reason,
            next_step="Wait for the rate-limit window to reset or adjust `limits` in the policy.",
        )
    if rule_id.startswith("budget:"):
        return DiagnosticInfo(
            error_code="ACTENTRA_BUDGET_EXCEEDED",
            category=DiagnosticCategory.POLICY_DECISION,
            component="SessionBudgetTracker",
            summary=f"Action denied by cumulative budget ({rule_id})",
            why=decision.reason,
            next_step="Start a new session or review `budgets` in the policy YAML.",
        )
    return DiagnosticInfo(
        error_code="ACTENTRA_POLICY_DENIED",
        category=DiagnosticCategory.POLICY_DECISION,
        component="PolicyEngine",
        summary=f"Action denied by policy (rule={rule_id})",
        why=decision.reason,
        next_step=(
            "Action violates an explicit DENY rule. Inspect `decision.rule_id` and "
            "`decision.risk_tags`; do not retry without changing the request or policy."
        ),
    )


def classify_postcondition_failure(
    outcome_status: str,
    observation_status: str | None,
    message: str,
) -> DiagnosticInfo:
    """Build a structured DiagnosticInfo for a postcondition verification failure."""
    if observation_status == "refuted":
        return DiagnosticInfo(
            error_code="ACTENTRA_POSTCONDITION_REFUTED",
            category=DiagnosticCategory.POSTCONDITION,
            component="Verifier",
            summary="Postcondition refuted: target state did not match expected state",
            why=message,
            next_step=(
                "Inspect `exc.observation` and the target resource; do not treat the operation "
                "as succeeded."
            ),
        )
    if observation_status == "unknown" or outcome_status == "unknown":
        return DiagnosticInfo(
            error_code="ACTENTRA_POSTCONDITION_UNKNOWN",
            category=DiagnosticCategory.POSTCONDITION,
            component="Verifier",
            summary="Postcondition outcome unknown (verifier unavailable or inconclusive)",
            why=message,
            next_step=(
                "Verify target state independently and call `boundary.reconcile_outcome("
                "crossing_id, observation=...)`."
            ),
        )
    return DiagnosticInfo(
        error_code="ACTENTRA_POSTCONDITION_ERROR",
        category=DiagnosticCategory.POSTCONDITION,
        component="Verifier",
        summary="Postcondition verification failed with an error",
        why=message,
        next_step="Inspect `exc.observation` and receipt lifecycle via `actentra lifecycle show`.",
    )
