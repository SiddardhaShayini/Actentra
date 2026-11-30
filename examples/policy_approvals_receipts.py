"""Intermediate example: policies, dry-run, approvals, validation errors, and receipts.

Run anywhere after installing Actentra:
    python policy_approvals_receipts.py
"""

from __future__ import annotations

import tempfile
from pathlib import Path

from actentra import (
    ActionBlockedError,
    Boundary,
    PolicyValidationError,
    load_policy_yaml,
    path_resource,
)


def main() -> None:
    # 1. Policy validation fails closed on permissive defaults or unknown keys
    print("[1] Testing PolicyValidationError on invalid policy...")
    try:
        load_policy_yaml(
            """\
version: 1
policy_id: invalid-demo
defaults:
  verdict: allow
rules: []
"""
        )
        raise AssertionError("Expected PolicyValidationError")
    except PolicyValidationError as exc:
        print(f"  Validation error caught: {exc}")

    with tempfile.TemporaryDirectory(prefix="actentra-policy-demo-") as tmp:
        root = Path(tmp).resolve()
        workspace = root / "workspace"
        workspace.mkdir()
        (workspace / "report.txt").write_text("Quarterly metrics: OK\n", encoding="utf-8")
        (workspace / ".env").write_text("SECRET_TOKEN=demo\n", encoding="utf-8")
        ws = path_resource(workspace).removeprefix("path:")

        policy_yaml = f"""\
version: 1
policy_id: intermediate-policy-demo
mode: enforce

defaults:
  verdict: deny
  reason: "Denied by default policy"

limits:
  - id: session-rate
    scope: session
    max_actions_per_minute: 60

rules:
  - id: deny-privilege-escalation
    match:
      risk_any: [privilege-escalation]
    verdict: deny
    reason: "Sensitive paths and privilege-escalating actions are denied"

  - id: allow-workspace-reads
    match:
      tool: fs.read
      verb: read
      resource: "path:{ws}/**"
    verdict: allow
    reason: "Allow reading workspace files"

  - id: ask-workspace-writes
    match:
      tool: fs.write
      verb: write
      resource: "path:{ws}/**"
    verdict: ask
    constraints:
      require_postcondition: true
      postcondition: digest_match
    reason: "Workspace writes require explicit human approval"
"""

        boundary = Boundary.from_yaml(
            policy_yaml=policy_yaml,
            receipts_db=root / "receipts.db",
            workspace_root=workspace,
            session_id="intermediate-session",
            agent_id="policy-demo-agent",
        )

        # 2. Dry-run simulation (does not execute or consume rate limits)
        print("\n[2] Dry-run predictions:")
        for label, tool, verb, rel in [
            ("read report.txt", "fs.read", "read", "report.txt"),
            ("read .env", "fs.read", "read", ".env"),
            ("write summary.txt", "fs.write", "write", "summary.txt"),
        ]:
            dec = boundary.dry_run(
                tool=tool,
                verb=verb,
                resource=path_resource(rel, workspace_root=workspace),
            )
            print(f"  {label:<20} -> verdict={dec.verdict.value:<5} rule={dec.rule_id}")

        # 3. ALLOW: execute workspace read
        print("\n[3] Executing ALLOW (fs.read report.txt)...")
        read_res = boundary.run(
            tool="fs.read",
            verb="read",
            resource=path_resource("report.txt", workspace_root=workspace),
        )
        print(
            f"  verdict={read_res.verdict.value} allowed={read_res.allowed} "
            f"result={read_res.result!r}"
        )

        # 4. DENY: .env read fails closed
        print("\n[4] Executing DENY (fs.read .env)...")
        try:
            boundary.run(
                tool="fs.read",
                verb="read",
                resource=path_resource(".env", workspace_root=workspace),
            )
        except ActionBlockedError as exc:
            print(f"  Blocked: verdict={exc.decision.verdict.value} rule={exc.decision.rule_id}")

        # 5. ASK: held first, then granted by exact canonical_hash, then executed & verified
        print("\n[5] Executing ASK (fs.write summary.txt)...")
        write_res_held = boundary.run(
            tool="fs.write",
            verb="write",
            resource=path_resource("summary.txt", workspace_root=workspace),
            params={"content": "Approved summary.\n", "create_parents": True},
            verify_postcondition=True,
            raise_on_blocked=False,
        )
        print(
            f"  Before approval: allowed={write_res_held.allowed} "
            f"verdict={write_res_held.verdict.value} hash={write_res_held.canonical_hash[:24]}..."
        )

        boundary.grant_approval(canonical_hash=write_res_held.canonical_hash)
        write_res_ok = boundary.run(
            tool="fs.write",
            verb="write",
            resource=path_resource("summary.txt", workspace_root=workspace),
            params={"content": "Approved summary.\n", "create_parents": True},
            verify_postcondition=True,
            raise_on_postcondition_failure=True,
        )
        print(
            f"  After approval : allowed={write_res_ok.allowed} "
            f"status={write_res_ok.status} verified={write_res_ok.verified}"
        )

        # 6. Inspect receipts and hash chain
        receipt = boundary.inspect_crossing(write_res_ok.crossing_id)
        integrity = boundary.verify_receipts(verify_envelopes=True)
        print("\n[6] Receipt & Hash-Chain Summary:")
        print(f"  Latest crossing lifecycle: {receipt.lifecycle_state}")
        print(f"  Recent receipts count    : {len(boundary.recent_receipts())}")
        print(f"  Hash-chain integrity     : ok={integrity.ok}, records={integrity.total_records}")


if __name__ == "__main__":
    main()
