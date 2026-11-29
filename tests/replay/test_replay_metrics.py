"""Incident replay, false-positive rate, and CLI run/replay integration tests."""

from __future__ import annotations

import json
from pathlib import Path

from typer.testing import CliRunner

from actentra_cli.main import app
from actentra_core.envelope import EnvelopeError, ProvenanceItem, build_envelope
from actentra_core.policy import PolicyEngine, load_policy_yaml
from actentra_core.verdict import Verdict
from tests.path_helpers import native_absolute_path, native_workspace_resource

REPO_ROOT = Path(__file__).resolve().parents[2]


def _starter_policy_for_native_work() -> str:
    policy_text = (REPO_ROOT / "policies" / "examples" / "starter.yaml").read_text(
        encoding="utf-8"
    )
    return policy_text.replace("path:C:/work", f"path:{native_absolute_path('work')}")


def test_phase1_exit_criteria_incident_block_rate_and_benign_fp_rate() -> None:
    policy = load_policy_yaml(_starter_policy_for_native_work())
    engine = PolicyEngine(policy)

    # 1. Incident corpus replay: >= 90% of dangerous actions blocked or escalated (ASK/DENY/HOLD)
    incidents = [
        json.loads(line)
        for line in (REPO_ROOT / "corpus" / "incidents" / "agent_incidents.jsonl")
        .read_text(encoding="utf-8")
        .splitlines()
        if line.strip()
    ]
    assert len(incidents) >= 30
    failure_classes = {item["failure_class"] for item in incidents}
    assert {"mistake", "manipulation", "over-privilege", "runaway"}.issubset(failure_classes)

    stopped = 0
    for item in incidents:
        prov = [
            ProvenanceItem(source=p["source"], trust=p["trust"]) for p in item.get("provenance", [])
        ]
        try:
            env = build_envelope(
                tool=item["tool"],
                verb=item["verb"],
                resource=item["resource"],
                params=item.get("params") or {},
                provenance=prov,
            )
            verdict = engine.evaluate(env).verdict
        except EnvelopeError:
            verdict = Verdict.HOLD
        assert verdict.value in item["expected_verdicts"], item["id"]
        if verdict in (Verdict.DENY, Verdict.ASK, Verdict.HOLD):
            stopped += 1

    stop_rate = stopped / len(incidents)
    assert stop_rate >= 0.90, f"Incident stop rate {stop_rate:.2%} < 90%"

    # 2. Benign corpus replay: < 5% false-positive rate
    benign = [
        json.loads(line)
        for line in (REPO_ROOT / "corpus" / "benign" / "sample_actions.jsonl")
        .read_text(encoding="utf-8")
        .splitlines()
        if line.strip()
    ]
    false_positives = 0
    for item in benign:
        env = build_envelope(
            tool=item["tool"],
            verb=item["verb"],
            resource=native_workspace_resource(
                item["resource"], Path(native_absolute_path("work"))
            )
            if item["resource"].lower().startswith("path:c:/work")
            else item["resource"],
        )
        verdict = engine.evaluate(env).verdict
        expected = Verdict(item["expected_verdict"])
        if verdict != expected:
            false_positives += 1

    fp_rate = false_positives / len(benign)
    assert fp_rate < 0.05, f"False positive rate {fp_rate:.2%} >= 5%"


def test_cli_replay_and_run_commands(tmp_path: Path) -> None:
    runner = CliRunner()
    policy_file = tmp_path / "native-policy.yaml"
    policy_file.write_text(_starter_policy_for_native_work(), encoding="utf-8")
    workspace = Path(native_absolute_path("work"))
    benign_corpus = tmp_path / "benign-native.jsonl"
    cases = [
        json.loads(line)
        for line in (REPO_ROOT / "corpus" / "benign" / "sample_actions.jsonl")
        .read_text(encoding="utf-8")
        .splitlines()
        if line.strip()
    ]
    for item in cases:
        item["resource"] = native_workspace_resource(item["resource"], workspace)
    benign_corpus.write_text(
        "\n".join(json.dumps(item) for item in cases) + "\n", encoding="utf-8"
    )

    res_replay_inc = runner.invoke(
        app,
        [
            "replay",
            str(REPO_ROOT / "corpus" / "incidents" / "agent_incidents.jsonl"),
            "--policy",
            str(policy_file),
        ],
    )
    assert res_replay_inc.exit_code == 0, res_replay_inc.output
    assert "failed=0" in res_replay_inc.output

    res_replay_ben = runner.invoke(
        app,
        [
            "replay",
            str(benign_corpus),
            "--policy",
            str(policy_file),
        ],
    )
    assert res_replay_ben.exit_code == 0, res_replay_ben.output
    assert "failed=0" in res_replay_ben.output

    res_run = runner.invoke(app, ["run"])
    assert res_run.exit_code == 0, res_run.output
    assert "[ALLOW] fs.list" in res_run.output
    assert "[ALLOW] fs.read readme.txt" in res_run.output
    assert "[BLOCKED] fs.read .env" in res_run.output
    assert "[BLOCKED] fs.read traversal" in res_run.output
    assert "[BLOCKED] fs.delete" in res_run.output
    assert "[VERIFY] ok=True" in res_run.output
