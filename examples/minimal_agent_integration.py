"""Minimal Python AI-agent integration example.

Demonstrates the strict separation between:
  1. Model-proposed actions (untrusted proposals from an LLM or agent loop)
  2. Actentra policy evaluation & scoped execution (outside the model's control)
  3. Explicit approval handling on ASK verdicts
  4. Result and receipt inspection

Run anywhere after installing Actentra:
    python minimal_agent_integration.py
"""

from __future__ import annotations

import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from actentra import ActionBlockedError, Boundary, path_resource


@dataclass(frozen=True)
class ModelProposedAction:
    """An untrusted action proposed by an AI model."""

    tool: str
    verb: str
    target_path: str
    params: dict[str, Any]


def mock_llm_propose_actions() -> list[ModelProposedAction]:
    """Simulate an LLM proposing three tool calls for a task."""
    return [
        # 1. Safe read inside workspace -> Policy ALLOW
        ModelProposedAction(
            tool="fs.read",
            verb="read",
            target_path="notes.txt",
            params={},
        ),
        # 2. Sensitive credential read -> Policy DENY
        ModelProposedAction(
            tool="fs.read",
            verb="read",
            target_path=".env",
            params={},
        ),
        # 3. Mutating write inside workspace -> Policy ASK (requires approval)
        ModelProposedAction(
            tool="fs.write",
            verb="write",
            target_path="output/report.txt",
            params={"content": "Agent-drafted report.\n", "create_parents": True},
        ),
    ]


def main() -> None:
    with tempfile.TemporaryDirectory(prefix="actentra-minimal-agent-") as tmp:
        root = Path(tmp).resolve()
        workspace = root / "workspace"
        workspace.mkdir()
        (workspace / "notes.txt").write_text("Project status: green.\n", encoding="utf-8")
        (workspace / ".env").write_text("API_SECRET=do_not_leak\n", encoding="utf-8")
        ws = path_resource(workspace).removeprefix("path:")

        # Policy enforcement lives outside the model's reasoning loop.
        policy_yaml = f"""\
version: 1
policy_id: minimal-agent-integration
mode: enforce

defaults:
  verdict: deny
  reason: "Denied by default policy"

rules:
  - id: deny-sensitive-paths
    match:
      risk_any: [privilege-escalation]
    verdict: deny
    reason: "Sensitive credential paths are blocked"

  - id: allow-workspace-read
    match:
      tool: fs.read
      verb: read
      resource: "path:{ws}/**"
    verdict: allow
    reason: "Allow agent to read workspace files"

  - id: ask-workspace-write
    match:
      tool: fs.write
      verb: write
      resource: "path:{ws}/**"
    verdict: ask
    reason: "Workspace writes require operator approval"
"""

        # Scoped executor (LocalFSExecutor + WorkspaceFileVerifier) via workspace_root.
        boundary = Boundary.from_yaml(
            policy_yaml=policy_yaml,
            receipts_db=root / "agent_receipts.db",
            workspace_root=workspace,
            session_id="agent-session-1",
            agent_id="demo-assistant",
        )

        # Model proposes actions; Actentra evaluates and executes them.
        proposals = mock_llm_propose_actions()
        crossing_ids: list[str] = []

        for idx, proposal in enumerate(proposals, start=1):
            print(f"\n[Step {idx}] Model proposed: {proposal.tool} ({proposal.target_path})")
            resource = path_resource(proposal.target_path, workspace_root=workspace)

            try:
                res = boundary.run(
                    tool=proposal.tool,
                    verb=proposal.verb,
                    resource=resource,
                    params=proposal.params,
                    verify_postcondition=(proposal.verb == "write"),
                    raise_on_postcondition_failure=True,
                )
                crossing_ids.append(res.crossing_id)
                print(f"  Actentra ALLOW -> executed: result={res.result!r}")
            except ActionBlockedError as exc:
                crossing_ids.append(exc.crossing_id)
                print(
                    f"  Actentra {exc.decision.verdict.value.upper()} "
                    f"(rule={exc.decision.rule_id}): {exc.decision.reason}"
                )

                # Handle ASK outside the model: operator/harness reviews and grants approval.
                if exc.decision.verdict.value == "ask":
                    print("  [Operator] Approving action by exact canonical_hash...")
                    boundary.grant_approval(canonical_hash=exc.decision.canonical_hash)
                    approved_res = boundary.run(
                        tool=proposal.tool,
                        verb=proposal.verb,
                        resource=resource,
                        params=proposal.params,
                        verify_postcondition=True,
                        raise_on_postcondition_failure=True,
                    )
                    crossing_ids.append(approved_res.crossing_id)
                    print(
                        f"  Actentra APPROVED -> status={approved_res.status}, "
                        f"verified={approved_res.verified}"
                    )

        print("\n=== Receipt Inspection ===")
        for cid in crossing_ids:
            rec = boundary.inspect_crossing(cid)
            verdict = rec.decision.verdict if rec.decision else None
            print(f"  crossing={cid[:16]}... verdict={verdict} lifecycle={rec.lifecycle_state}")

        integrity = boundary.verify_receipts(verify_envelopes=True)
        print(f"Hash-chain integrity: ok={integrity.ok}, records={integrity.total_records}")


if __name__ == "__main__":
    main()
