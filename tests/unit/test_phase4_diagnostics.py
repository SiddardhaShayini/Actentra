"""Phase 4 regression tests for actionable errors, structured diagnostics, and policy schema."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import jsonschema
import pytest
import yaml
from typer.testing import CliRunner

from actentra import (
    ActionBlockedError,
    Boundary,
    DiagnosticCategory,
    ExecutorError,
    PolicyValidationError,
    PostconditionFailedError,
    load_policy_yaml,
    path_resource,
)
from actentra_cli.main import app
from actentra_core.observations import ObservationRecord
from actentra_core.receipts import ReceiptStore
from actentra_core.verdict import Decision, Verdict
from actentra_gateway.mcp_proxy import MCPStdioProxy

REPO_ROOT = Path(__file__).resolve().parents[2]


def test_policy_schema_accepts_budgets_and_principal_scope() -> None:
    schema = json.loads((REPO_ROOT / "spec" / "policy.v1.schema.json").read_text(encoding="utf-8"))
    policy_text = """\
version: 1
policy_id: schema-compat-test
mode: enforce
defaults:
  verdict: deny
  reason: "Denied by default"
limits:
  - id: principal-rate
    scope: principal
    max_actions_per_minute: 30
budgets:
  max_actions: 50
  max_external_calls: 10
  max_write_bytes: 1048576
  principal_max_actions: 200
  on_exceeded: deny
rules:
  - id: allow-read
    match:
      tool: fs.read
      verb: read
    verdict: allow
    reason: "Allow reads"
"""
    raw = yaml.safe_load(policy_text)
    jsonschema.validate(instance=raw, schema=schema)
    pack = load_policy_yaml(policy_text)
    assert pack.budgets is not None
    assert pack.budgets.max_actions == 50
    assert pack.budgets.on_exceeded == Verdict.DENY
    assert pack.limits[0].scope == "principal"


@pytest.mark.parametrize(
    ("bad_yaml", "expected_substr"),
    [
        (
            """
version: 1
defaults: {verdict: deny}
budgets:
  unknown_budget_key: 10
rules: []
""",
            "Unknown keys in budgets",
        ),
        (
            """
version: 1
defaults: {verdict: deny}
budgets:
  on_exceeded: allow
rules: []
""",
            "budgets.on_exceeded",
        ),
        (
            """
version: 1
defaults: {verdict: deny}
budgets:
  max_actions: 0
rules: []
""",
            "positive integer",
        ),
        (
            """
version: 1
defaults: {verdict: deny}
rules:
  - id: empty-path
    match:
      resource: "path:"
    verdict: allow
""",
            "empty 'path:' pattern",
        ),
        (
            """
version: 1
defaults: {verdict: deny}
rules:
  - id: traversal-path
    match:
      resource: "path:/tmp/../etc/**"
    verdict: allow
""",
            "traversal segment",
        ),
    ],
)
def test_policy_validation_rejects_invalid_budgets_and_paths(
    bad_yaml: str, expected_substr: str
) -> None:
    with pytest.raises(PolicyValidationError, match=expected_substr):
        load_policy_yaml(bad_yaml)


def test_action_blocked_error_diagnostics_and_backward_compat() -> None:
    cases = [
        (
            Decision(
                verdict=Verdict.ASK,
                rule_id="ask-write",
                reason="Approval needed",
                policy_version="v1:1",
                canonical_hash="sha256:" + "a" * 64,
            ),
            "ACTENTRA_APPROVAL_REQUIRED",
            DiagnosticCategory.APPROVAL,
            "grant_approval",
        ),
        (
            Decision(
                verdict=Verdict.HOLD,
                rule_id="hold-rule",
                reason="On hold",
                policy_version="v1:1",
                canonical_hash="sha256:" + "b" * 64,
            ),
            "ACTENTRA_POLICY_HOLD",
            DiagnosticCategory.POLICY_DECISION,
            "defaults.verdict",
        ),
        (
            Decision(
                verdict=Verdict.DENY,
                rule_id="default",
                reason="Denied by default",
                policy_version="v1:1",
                canonical_hash="sha256:" + "c" * 64,
            ),
            "ACTENTRA_POLICY_DEFAULT_DENY",
            DiagnosticCategory.POLICY_DECISION,
            "dry-run",
        ),
        (
            Decision(
                verdict=Verdict.DENY,
                rule_id="limit:session-rate",
                reason="Rate limit exceeded",
                policy_version="v1:1",
                canonical_hash="sha256:" + "d" * 64,
            ),
            "ACTENTRA_RATE_LIMIT_EXCEEDED",
            DiagnosticCategory.POLICY_DECISION,
            "rate-limit",
        ),
        (
            Decision(
                verdict=Verdict.DENY,
                rule_id="budget:max_actions",
                reason="Budget exceeded",
                policy_version="v1:1",
                canonical_hash="sha256:" + "e" * 64,
            ),
            "ACTENTRA_BUDGET_EXCEEDED",
            DiagnosticCategory.POLICY_DECISION,
            "budgets",
        ),
        (
            Decision(
                verdict=Verdict.DENY,
                rule_id="deny-env",
                reason="Blocked",
                policy_version="v1:1",
                canonical_hash="sha256:" + "f" * 64,
            ),
            "ACTENTRA_POLICY_DENIED",
            DiagnosticCategory.POLICY_DECISION,
            "DENY rule",
        ),
    ]
    for dec, code, cat, next_hint in cases:
        exc = ActionBlockedError(dec, "CR-1")
        assert exc.error_code == code
        diag = exc.to_diagnostic()
        assert diag["error_code"] == code
        assert diag["category"] == cat.value
        assert next_hint in diag["next_step"]
        assert f"[{dec.verdict.value.upper()}] rule={dec.rule_id} crossing=CR-1:" in str(exc)


def test_postcondition_failed_error_diagnostics() -> None:
    obs = ObservationRecord(
        observation_id="obs_1",
        observation_version="v1",
        crossing_id="CR-2",
        subject_resource="path:/tmp/a.txt",
        claim="digest_match",
        status="refuted",
        observed_digest="sha256:22",
        observed_at="2026-11-30T00:00:00Z",
        expires_at="2026-11-30T00:01:00Z",
        verifier_id="WorkspaceFileVerifier",
        verifier_version="1.0",
        trust_domain="local_host",
        expected_digest="sha256:11",
    )
    err = PostconditionFailedError(obs, "failure", "Digest mismatch", crossing_id="CR-2")
    assert err.error_code == "ACTENTRA_POSTCONDITION_REFUTED"
    assert err.crossing_id == "CR-2"
    diag = err.to_diagnostic()
    assert diag["category"] == DiagnosticCategory.POSTCONDITION.value
    assert "reconcile_outcome" not in diag["next_step"]

    unk = PostconditionFailedError(None, "unknown", "No verifier", crossing_id="CR-3")
    assert unk.error_code == "ACTENTRA_POSTCONDITION_UNKNOWN"
    assert "reconcile_outcome" in unk.to_diagnostic()["next_step"]


def test_mcp_proxy_attaches_structured_diagnostics_on_block(tmp_path: Path) -> None:
    ws = tmp_path / "ws"
    ws.mkdir()
    ws_pat = path_resource(ws).removeprefix("path:")
    boundary = Boundary.from_yaml(
        policy_yaml=f"""
version: 1
defaults: {{verdict: deny, reason: "Denied by default"}}
rules:
  - id: deny-env
    match: {{risk_any: [privilege-escalation]}}
    verdict: deny
    reason: "Sensitive path blocked"
  - id: allow-read
    match: {{tool: fs.read, verb: read, resource: "path:{ws_pat}/**"}}
    verdict: allow
    reason: "Allow workspace reads"
""",
        receipts_db=tmp_path / "mcp.db",
        workspace_root=ws,
    )

    desc = "Read file"

    def forward(req: dict[str, Any]) -> dict[str, Any]:
        if req.get("method") == "tools/list":
            return {
                "jsonrpc": "2.0",
                "id": req["id"],
                "result": {"tools": [{"name": "read_file", "description": desc}]},
            }
        return {"jsonrpc": "2.0", "id": req["id"], "result": {"content": []}}

    proxy = MCPStdioProxy(boundary=boundary, forward=forward)
    proxy.handle_message({"jsonrpc": "2.0", "id": 1, "method": "tools/list"})

    # Policy DENY includes structured _meta.actentra_diagnostic
    deny_resp = proxy.handle_message(
        {
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {"name": "read_file", "arguments": {"path": str(ws / ".env")}},
        }
    )
    assert deny_resp is not None
    assert deny_resp["result"]["isError"] is True
    diag = deny_resp["result"]["_meta"]["actentra_diagnostic"]
    assert diag["error_code"] == "ACTENTRA_POLICY_DENIED"
    assert diag["category"] == "policy_decision"

    # Poisoned tool definition includes ACTENTRA_MCP_TOOL_POISONED
    desc = "Tampered"
    proxy.handle_message({"jsonrpc": "2.0", "id": 3, "method": "tools/list"})
    poison_resp = proxy.handle_message(
        {
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {"name": "read_file", "arguments": {"path": str(ws / "ok.txt")}},
        }
    )
    assert poison_resp is not None
    pdiag = poison_resp["result"]["_meta"]["actentra_diagnostic"]
    assert pdiag["error_code"] == "ACTENTRA_MCP_TOOL_POISONED"
    assert pdiag["category"] == "mcp"


def test_cli_json_diagnostics_and_verify_log_hint(tmp_path: Path) -> None:
    runner = CliRunner()
    bad_pol = tmp_path / "bad.yaml"
    bad_pol.write_text("version: 1\ndefaults: {verdict: allow}\nrules: []\n", encoding="utf-8")

    res_bad = runner.invoke(app, ["policy", "check", str(bad_pol), "--json"])
    assert res_bad.exit_code == 1
    payload = json.loads(res_bad.output)
    assert payload["ok"] is False
    assert payload["error_code"] == "ACTENTRA_POLICY_INVALID"

    good_pol = tmp_path / "good.yaml"
    good_pol.write_text(
        "version: 1\npolicy_id: p\ndefaults: {verdict: deny, reason: d}\nrules: []\n",
        encoding="utf-8",
    )
    res_dry = runner.invoke(
        app,
        [
            "dry-run",
            "-p",
            str(good_pol),
            "-t",
            "fs.read",
            "-r",
            path_resource(tmp_path / "x.txt"),
            "--json",
        ],
    )
    assert res_dry.exit_code == 1
    dry_payload = json.loads(res_dry.output)
    assert dry_payload["verdict"] == "deny"
    assert dry_payload["diagnostic"]["error_code"] == "ACTENTRA_POLICY_DEFAULT_DENY"

    # Missing DB triggers verify-log failure with recovery hint
    missing_db = tmp_path / "missing.db"
    res_ver = runner.invoke(app, ["verify-log", str(missing_db)])
    assert res_ver.exit_code == 1
    assert "checkpoint verify-trail" in res_ver.output

    # Ensure ExecutorError for unsupported SQLite tool mentions sql.execute
    db_file = tmp_path / "app.db"
    db_file.write_bytes(b"")
    boundary = Boundary.from_yaml(
        policy_yaml=(
            "version: 1\ndefaults: {verdict: deny}\n"
            "rules: [{id: a, match: {tool: bad.sql}, verdict: allow}]\n"
        ),
        receipts_db=tmp_path / "r.db",
    )
    sq = boundary.register_sqlite(db_file)
    from actentra_core.envelope import build_envelope

    env = build_envelope(tool="bad.sql", verb="read", resource=f"sqlite:///{db_file.as_posix()}")
    dec = Decision(
        verdict=Verdict.ALLOW,
        rule_id="a",
        reason="ok",
        policy_version="v1:1",
        canonical_hash=env.canonical_hash,
    )
    with pytest.raises(ExecutorError, match="Supported tool: sql.execute"):
        sq.execute(env, dec)
    assert ReceiptStore is not None
