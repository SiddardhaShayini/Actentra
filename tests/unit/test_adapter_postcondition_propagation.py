"""Regression tests for agent-facing postcondition outcome propagation across adapters."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from actentra import (
    ActionBlockedError,
    Boundary,
    FunctionCallAdapter,
    PostconditionFailedError,
    wrap_langchain_tool,
)
from actentra_core.observations import ObservationRecord, build_observation
from actentra_core.policy import load_policy_yaml
from actentra_core.receipts import ReceiptStore, verify_log
from actentra_executors.verifiers import WorkspaceFileVerifier
from actentra_gateway.mcp_proxy import MCPStdioProxy


def _build_policy(workspace: Path) -> Any:
    return load_policy_yaml(
        f"""
version: 1
policy_id: adapter-postcondition-test
mode: enforce
defaults: {{ verdict: deny }}
rules:
  - id: ask-write-approval
    match:
      tool: "write_file"
      verb: "write"
      resource: "path:{workspace.as_posix()}/needs_approval/**"
    verdict: ask
    reason: "Approval required"
  - id: ask-mcp-approval
    match:
      tool: "fs.write"
      verb: "write"
      resource: "path:{workspace.as_posix()}/needs_approval/**"
    verdict: ask
    reason: "Approval required"
  - id: allow-write-verified
    match: {{ tool: "write_file", verb: "write", resource: "path:{workspace.as_posix()}/**" }}
    verdict: allow
    constraints:
      require_postcondition: true
      postcondition: "digest_match"
  - id: allow-mcp-write-verified
    match: {{ tool: "fs.write", verb: "write", resource: "path:{workspace.as_posix()}/**" }}
    verdict: allow
    constraints:
      require_postcondition: true
      postcondition: "digest_match"
"""
    )


class _UnknownVerifier:
    verifier_id = "test.verifier.unknown"
    verifier_version = "1.0.0"

    def verify(
        self,
        *,
        resource: str,
        claim: str,
        crossing_id: str | None = None,
        expected_digest: str | None = None,
    ) -> ObservationRecord:
        return build_observation(
            subject_resource=resource,
            claim=claim,
            status="unknown",
            verifier_id=self.verifier_id,
            verifier_version=self.verifier_version,
            trust_domain="local_host",
            crossing_id=crossing_id,
            error="Verifier could not determine target state",
        )


def _latest_outcome(store: ReceiptStore) -> Any:
    outcomes = [r for r in store.iter_records() if r.record_type == "outcome"]
    assert outcomes, "Expected at least one outcome receipt"
    return outcomes[-1]


def _latest_decision(store: ReceiptStore) -> Any:
    decisions = [r for r in store.iter_records() if r.record_type == "decision"]
    assert decisions, "Expected at least one decision receipt"
    return decisions[-1]


# ---------------------------------------------------------------------------
# 1. FunctionCallAdapter
# ---------------------------------------------------------------------------


def test_function_calling_adapter_postcondition_and_error_outcomes(tmp_path: Path) -> None:
    workspace = tmp_path / "work"
    workspace.mkdir()
    policy = _build_policy(workspace)

    # 1. Executor succeeds and postcondition passes
    db1 = tmp_path / "fc_pass.db"
    store1 = ReceiptStore(db1)
    boundary1 = Boundary(
        policy=policy,
        receipt_store=store1,
        verifier=WorkspaceFileVerifier(workspace),
    )
    adapter1 = FunctionCallAdapter(boundary1)
    target_ok = workspace / "ok.txt"

    def write_ok(path: str, content: str) -> str:
        Path(path).write_text(content, encoding="utf-8")
        return "EXECUTOR_OK"

    adapter1.register_tool("write_file", write_ok, verb="write")
    resp_ok = adapter1.execute_call(
        {
            "id": "call_1",
            "name": "write_file",
            "arguments": {"path": str(target_ok), "content": "hello"},
        }
    )
    assert resp_ok["is_error"] is False
    assert resp_ok["content"] == "EXECUTOR_OK"
    out1 = _latest_outcome(store1)
    assert out1.status == "success"
    assert out1.evidence_status == "externally_verified"
    assert verify_log(db1).ok is True

    # 2. Executor succeeds and postcondition is refuted
    db2 = tmp_path / "fc_refuted.db"
    store2 = ReceiptStore(db2)
    boundary2 = Boundary(
        policy=policy,
        receipt_store=store2,
        verifier=WorkspaceFileVerifier(workspace),
    )
    adapter2 = FunctionCallAdapter(boundary2)
    target_missing = workspace / "missing.txt"
    adapter2.register_tool(
        "write_file",
        lambda path, content: "EXECUTOR_CLAIMED_SUCCESS",
        verb="write",
    )
    resp_refuted = adapter2.execute_call(
        {
            "id": "call_2",
            "name": "write_file",
            "arguments": {"path": str(target_missing), "content": "hello"},
        }
    )
    assert resp_refuted["is_error"] is True
    assert "EXECUTOR_CLAIMED_SUCCESS" not in resp_refuted["content"]
    payload2 = json.loads(resp_refuted["content"])
    assert payload2["outcome_status"] == "failure"
    assert payload2["verification_status"] == "refuted"
    assert payload2["failure_reason"] == "postcondition_refuted"
    assert payload2["execution_attempted"] is True
    out2 = _latest_outcome(store2)
    assert out2.status == "failure"
    assert out2.reason == "postcondition_refuted"
    assert out2.evidence_status == "locally_observed"
    assert verify_log(db2).ok is True

    # 3. Executor succeeds and postcondition is unknown
    db3 = tmp_path / "fc_unknown.db"
    store3 = ReceiptStore(db3)
    boundary3 = Boundary(
        policy=policy,
        receipt_store=store3,
        verifier=_UnknownVerifier(),
    )
    adapter3 = FunctionCallAdapter(boundary3)
    adapter3.register_tool(
        "write_file",
        lambda path, content: "EXECUTOR_CLAIMED_SUCCESS",
        verb="write",
    )
    resp_unknown = adapter3.execute_call(
        {
            "id": "call_3",
            "name": "write_file",
            "arguments": {"path": str(workspace / "unk.txt"), "content": "hello"},
        }
    )
    assert resp_unknown["is_error"] is True
    assert "EXECUTOR_CLAIMED_SUCCESS" not in resp_unknown["content"]
    payload3 = json.loads(resp_unknown["content"])
    assert payload3["outcome_status"] == "unknown"
    assert payload3["verification_status"] == "unknown"
    assert payload3["failure_reason"] == "postcondition_unknown"
    assert payload3["execution_attempted"] is True
    out3 = _latest_outcome(store3)
    assert out3.status == "unknown"
    assert out3.reason == "postcondition_unknown"
    assert verify_log(db3).ok is True

    # 4. Executor raises
    db4 = tmp_path / "fc_raises.db"
    store4 = ReceiptStore(db4)
    boundary4 = Boundary(
        policy=policy,
        receipt_store=store4,
        verifier=WorkspaceFileVerifier(workspace),
    )
    adapter4 = FunctionCallAdapter(boundary4)

    def write_boom(path: str, content: str) -> str:
        raise RuntimeError("disk_full")

    adapter4.register_tool("write_file", write_boom, verb="write")
    resp_err = adapter4.execute_call(
        {
            "id": "call_4",
            "name": "write_file",
            "arguments": {"path": str(workspace / "boom.txt"), "content": "hello"},
        }
    )
    assert resp_err["is_error"] is True
    assert "RuntimeError" in resp_err["content"]
    out4 = _latest_outcome(store4)
    assert out4.status == "failure"
    assert out4.error == "RuntimeError"
    assert verify_log(db4).ok is True

    # 5. Policy denies execution
    db5 = tmp_path / "fc_deny.db"
    store5 = ReceiptStore(db5)
    boundary5 = Boundary(
        policy=policy,
        receipt_store=store5,
        verifier=WorkspaceFileVerifier(workspace),
    )
    adapter5 = FunctionCallAdapter(boundary5)
    adapter5.register_tool("write_file", write_ok, verb="write")
    resp_deny = adapter5.execute_call(
        {
            "id": "call_5",
            "name": "write_file",
            "arguments": {"path": str(tmp_path / "outside.txt"), "content": "hello"},
        }
    )
    assert resp_deny["is_error"] is True
    assert "Blocked by Actentra policy" in resp_deny["content"]
    dec5 = _latest_decision(store5)
    assert dec5.verdict == "deny"
    assert verify_log(db5).ok is True

    # 6. Approval is denied
    db6 = tmp_path / "fc_ask_denied.db"
    store6 = ReceiptStore(db6)
    boundary6 = Boundary(
        policy=policy,
        receipt_store=store6,
        verifier=WorkspaceFileVerifier(workspace),
        approval_callback=lambda _env, _dec: False,
    )
    adapter6 = FunctionCallAdapter(boundary6)
    adapter6.register_tool("write_file", write_ok, verb="write")
    resp_ask = adapter6.execute_call(
        {
            "id": "call_6",
            "name": "write_file",
            "arguments": {
                "path": str(workspace / "needs_approval" / "file.txt"),
                "content": "hello",
            },
        }
    )
    assert resp_ask["is_error"] is True
    assert "Blocked by Actentra policy" in resp_ask["content"]
    dec6 = _latest_decision(store6)
    assert dec6.verdict == "ask"
    assert verify_log(db6).ok is True


# ---------------------------------------------------------------------------
# 2. LangChainToolWrapper
# ---------------------------------------------------------------------------


def test_langchain_wrapper_postcondition_and_error_outcomes(tmp_path: Path) -> None:
    workspace = tmp_path / "work"
    workspace.mkdir()
    policy = _build_policy(workspace)

    # 1. Executor succeeds and postcondition passes
    db1 = tmp_path / "lc_pass.db"
    store1 = ReceiptStore(db1)
    boundary1 = Boundary(
        policy=policy,
        receipt_store=store1,
        verifier=WorkspaceFileVerifier(workspace),
    )

    def write_ok(path: str, content: str) -> str:
        Path(path).write_text(content, encoding="utf-8")
        return "LC_OK"

    wrapped1 = wrap_langchain_tool(write_ok, boundary1, tool_name="write_file", verb="write")
    res_ok = wrapped1.invoke({"path": str(workspace / "lc_ok.txt"), "content": "hi"})
    assert res_ok == "LC_OK"
    out1 = _latest_outcome(store1)
    assert out1.status == "success"
    assert out1.evidence_status == "externally_verified"
    assert verify_log(db1).ok is True

    # 2. Executor succeeds and postcondition is refuted
    db2 = tmp_path / "lc_refuted.db"
    store2 = ReceiptStore(db2)
    boundary2 = Boundary(
        policy=policy,
        receipt_store=store2,
        verifier=WorkspaceFileVerifier(workspace),
    )
    wrapped2 = wrap_langchain_tool(
        lambda path, content: "LC_CLAIMED_OK",
        boundary2,
        tool_name="write_file",
        verb="write",
    )
    with pytest.raises(PostconditionFailedError) as exc_refuted:
        wrapped2.invoke({"path": str(workspace / "lc_missing.txt"), "content": "hi"})
    assert exc_refuted.value.outcome_status == "failure"
    assert exc_refuted.value.observation is not None
    assert exc_refuted.value.observation.status == "refuted"
    assert exc_refuted.value.to_outcome_summary() == {
        "outcome_status": "failure",
        "verification_status": "refuted",
        "failure_reason": "postcondition_refuted",
        "execution_attempted": True,
    }
    out2 = _latest_outcome(store2)
    assert out2.status == "failure"
    assert out2.reason == "postcondition_refuted"
    assert verify_log(db2).ok is True

    # 3. Executor succeeds and postcondition is unknown
    db3 = tmp_path / "lc_unknown.db"
    store3 = ReceiptStore(db3)
    boundary3 = Boundary(
        policy=policy,
        receipt_store=store3,
        verifier=_UnknownVerifier(),
    )
    wrapped3 = wrap_langchain_tool(
        lambda path, content: "LC_CLAIMED_OK",
        boundary3,
        tool_name="write_file",
        verb="write",
    )
    with pytest.raises(PostconditionFailedError) as exc_unknown:
        wrapped3.invoke({"path": str(workspace / "lc_unk.txt"), "content": "hi"})
    assert exc_unknown.value.outcome_status == "unknown"
    assert exc_unknown.value.to_outcome_summary() == {
        "outcome_status": "unknown",
        "verification_status": "unknown",
        "failure_reason": "postcondition_unknown",
        "execution_attempted": True,
    }
    out3 = _latest_outcome(store3)
    assert out3.status == "unknown"
    assert out3.reason == "postcondition_unknown"
    assert verify_log(db3).ok is True

    # 4. Executor raises
    db4 = tmp_path / "lc_raises.db"
    store4 = ReceiptStore(db4)
    boundary4 = Boundary(
        policy=policy,
        receipt_store=store4,
        verifier=WorkspaceFileVerifier(workspace),
    )

    def write_boom(path: str, content: str) -> str:
        raise RuntimeError("io_error")

    wrapped4 = wrap_langchain_tool(write_boom, boundary4, tool_name="write_file", verb="write")
    with pytest.raises(RuntimeError, match="io_error"):
        wrapped4.invoke({"path": str(workspace / "lc_boom.txt"), "content": "hi"})
    out4 = _latest_outcome(store4)
    assert out4.status == "failure"
    assert out4.error == "RuntimeError"
    assert verify_log(db4).ok is True

    # 5. Policy denies execution
    db5 = tmp_path / "lc_deny.db"
    store5 = ReceiptStore(db5)
    boundary5 = Boundary(
        policy=policy,
        receipt_store=store5,
        verifier=WorkspaceFileVerifier(workspace),
    )
    wrapped5 = wrap_langchain_tool(write_ok, boundary5, tool_name="write_file", verb="write")
    with pytest.raises(ActionBlockedError):
        wrapped5.invoke({"path": str(tmp_path / "outside.txt"), "content": "hi"})
    dec5 = _latest_decision(store5)
    assert dec5.verdict == "deny"
    assert verify_log(db5).ok is True

    # 6. Approval is denied
    db6 = tmp_path / "lc_ask_denied.db"
    store6 = ReceiptStore(db6)
    boundary6 = Boundary(
        policy=policy,
        receipt_store=store6,
        verifier=WorkspaceFileVerifier(workspace),
        approval_callback=lambda _env, _dec: False,
    )
    wrapped6 = wrap_langchain_tool(write_ok, boundary6, tool_name="write_file", verb="write")
    with pytest.raises(ActionBlockedError):
        wrapped6.invoke({"path": str(workspace / "needs_approval" / "lc.txt"), "content": "hi"})
    dec6 = _latest_decision(store6)
    assert dec6.verdict == "ask"
    assert verify_log(db6).ok is True


# ---------------------------------------------------------------------------
# 3. MCPStdioProxy
# ---------------------------------------------------------------------------


def test_mcp_proxy_postcondition_and_error_outcomes(tmp_path: Path) -> None:
    workspace = tmp_path / "work"
    workspace.mkdir()
    policy = _build_policy(workspace)

    def _call_msg(req_id: int, path: str) -> dict[str, Any]:
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "method": "tools/call",
            "params": {
                "name": "write_file",
                "arguments": {"path": path, "content": "hello"},
            },
        }

    # 1. Executor succeeds and postcondition passes
    db1 = tmp_path / "mcp_pass.db"
    store1 = ReceiptStore(db1)
    boundary1 = Boundary(
        policy=policy,
        receipt_store=store1,
        verifier=WorkspaceFileVerifier(workspace),
    )

    def forward_ok(msg: dict[str, Any]) -> dict[str, Any]:
        target = Path(msg["params"]["arguments"]["path"])
        target.write_text("hello", encoding="utf-8")
        return {
            "jsonrpc": "2.0",
            "id": msg["id"],
            "result": {"content": [{"type": "text", "text": "MCP_EXECUTOR_OK"}]},
        }

    proxy1 = MCPStdioProxy(boundary=boundary1, forward=forward_ok, taint_on_untrusted_tool=False)
    resp1 = proxy1.handle_message(_call_msg(1, str(workspace / "mcp_ok.txt")))
    assert resp1 is not None
    assert resp1["result"].get("isError") is not True
    assert resp1["result"]["content"][0]["text"] == "MCP_EXECUTOR_OK"
    out1 = _latest_outcome(store1)
    assert out1.status == "success"
    assert out1.evidence_status == "externally_verified"
    assert verify_log(db1).ok is True

    # 2. Executor succeeds and postcondition is refuted
    db2 = tmp_path / "mcp_refuted.db"
    store2 = ReceiptStore(db2)
    boundary2 = Boundary(
        policy=policy,
        receipt_store=store2,
        verifier=WorkspaceFileVerifier(workspace),
    )

    def forward_pretend(msg: dict[str, Any]) -> dict[str, Any]:
        return {
            "jsonrpc": "2.0",
            "id": msg["id"],
            "result": {"content": [{"type": "text", "text": "MCP_CLAIMED_OK"}]},
        }

    proxy2 = MCPStdioProxy(
        boundary=boundary2, forward=forward_pretend, taint_on_untrusted_tool=False
    )
    resp2 = proxy2.handle_message(_call_msg(2, str(workspace / "mcp_missing.txt")))
    assert resp2 is not None
    assert "error" not in resp2
    assert resp2["result"]["isError"] is True
    assert "MCP_CLAIMED_OK" not in resp2["result"]["content"][0]["text"]
    assert resp2["result"]["_meta"]["actentra_outcome"] == {
        "outcome_status": "failure",
        "verification_status": "refuted",
        "failure_reason": "postcondition_refuted",
        "execution_attempted": True,
    }
    assert (
        resp2["result"]["_meta"]["actentra_diagnostic"]["error_code"]
        == "ACTENTRA_POSTCONDITION_REFUTED"
    )
    out2 = _latest_outcome(store2)
    assert out2.status == "failure"
    assert out2.reason == "postcondition_refuted"
    assert verify_log(db2).ok is True

    # 3. Executor succeeds and postcondition is unknown
    db3 = tmp_path / "mcp_unknown.db"
    store3 = ReceiptStore(db3)
    boundary3 = Boundary(
        policy=policy,
        receipt_store=store3,
        verifier=_UnknownVerifier(),
    )
    proxy3 = MCPStdioProxy(
        boundary=boundary3, forward=forward_pretend, taint_on_untrusted_tool=False
    )
    resp3 = proxy3.handle_message(_call_msg(3, str(workspace / "mcp_unk.txt")))
    assert resp3 is not None
    assert "error" not in resp3
    assert resp3["result"]["isError"] is True
    assert "MCP_CLAIMED_OK" not in resp3["result"]["content"][0]["text"]
    assert resp3["result"]["_meta"]["actentra_outcome"] == {
        "outcome_status": "unknown",
        "verification_status": "unknown",
        "failure_reason": "postcondition_unknown",
        "execution_attempted": True,
    }
    assert (
        resp3["result"]["_meta"]["actentra_diagnostic"]["error_code"]
        == "ACTENTRA_POSTCONDITION_UNKNOWN"
    )
    out3 = _latest_outcome(store3)
    assert out3.status == "unknown"
    assert out3.reason == "postcondition_unknown"
    assert verify_log(db3).ok is True

    # 4. Executor raises
    db4 = tmp_path / "mcp_raises.db"
    store4 = ReceiptStore(db4)
    boundary4 = Boundary(
        policy=policy,
        receipt_store=store4,
        verifier=WorkspaceFileVerifier(workspace),
    )

    def forward_boom(msg: dict[str, Any]) -> dict[str, Any]:
        raise RuntimeError("downstream_crash")

    proxy4 = MCPStdioProxy(boundary=boundary4, forward=forward_boom, taint_on_untrusted_tool=False)
    resp4 = proxy4.handle_message(_call_msg(4, str(workspace / "mcp_boom.txt")))
    assert resp4 is not None
    assert resp4["error"]["code"] == -32603
    assert "RuntimeError" in resp4["error"]["message"]
    out4 = _latest_outcome(store4)
    assert out4.status == "failure"
    assert out4.error == "RuntimeError"
    assert verify_log(db4).ok is True

    # 5. Policy denies execution
    db5 = tmp_path / "mcp_deny.db"
    store5 = ReceiptStore(db5)
    boundary5 = Boundary(
        policy=policy,
        receipt_store=store5,
        verifier=WorkspaceFileVerifier(workspace),
    )
    proxy5 = MCPStdioProxy(boundary=boundary5, forward=forward_ok, taint_on_untrusted_tool=False)
    resp5 = proxy5.handle_message(_call_msg(5, str(tmp_path / "outside.txt")))
    assert resp5 is not None
    assert resp5["result"]["isError"] is True
    assert "Actentra blocked action" in resp5["result"]["content"][0]["text"]
    dec5 = _latest_decision(store5)
    assert dec5.verdict == "deny"
    assert verify_log(db5).ok is True

    # 6. Approval is denied
    db6 = tmp_path / "mcp_ask_denied.db"
    store6 = ReceiptStore(db6)
    boundary6 = Boundary(
        policy=policy,
        receipt_store=store6,
        verifier=WorkspaceFileVerifier(workspace),
        approval_callback=lambda _env, _dec: False,
    )
    proxy6 = MCPStdioProxy(boundary=boundary6, forward=forward_ok, taint_on_untrusted_tool=False)
    resp6 = proxy6.handle_message(_call_msg(6, str(workspace / "needs_approval" / "mcp.txt")))
    assert resp6 is not None
    assert resp6["result"]["isError"] is True
    assert "Actentra blocked action" in resp6["result"]["content"][0]["text"]
    dec6 = _latest_decision(store6)
    assert dec6.verdict == "ask"
    assert verify_log(db6).ok is True


def test_boundary_execute_default_compatibility_and_no_verifier_unknown(tmp_path: Path) -> None:
    """Boundary.execute default stays unchanged; missing verifier reports unknown."""
    workspace = tmp_path / "work"
    workspace.mkdir()
    policy = _build_policy(workspace)

    # 1. Direct Boundary.execute() without raise_on_postcondition_failure preserves default return
    db_direct = tmp_path / "direct.db"
    store_direct = ReceiptStore(db_direct)
    boundary_direct = Boundary(
        policy=policy,
        receipt_store=store_direct,
        verifier=WorkspaceFileVerifier(workspace),
    )
    direct_res = boundary_direct.execute(
        tool="write_file",
        verb="write",
        resource=f"path:{(workspace / 'missing.txt').as_posix()}",
        params={"path": str(workspace / "missing.txt"), "content": "hello"},
        fn=lambda _env, _dec: "DIRECT_DEFAULT_RETURN",
    )
    assert direct_res == "DIRECT_DEFAULT_RETURN"
    assert _latest_outcome(store_direct).status == "failure"

    # 2. FunctionCallAdapter with verifier=None reports unknown outcome and never returns raw result
    db_fc = tmp_path / "fc_noverifier.db"
    store_fc = ReceiptStore(db_fc)
    boundary_fc = Boundary(policy=policy, receipt_store=store_fc, verifier=None)
    adapter = FunctionCallAdapter(boundary_fc)
    adapter.register_tool("write_file", lambda path, content: "SHOULD_NOT_SUCCEED", verb="write")
    resp = adapter.execute_call(
        {
            "id": "call_noverifier",
            "name": "write_file",
            "arguments": {"path": str(workspace / "nv.txt"), "content": "hello"},
        }
    )
    assert resp["is_error"] is True
    assert "SHOULD_NOT_SUCCEED" not in resp["content"]
    payload = json.loads(resp["content"])
    assert payload["outcome_status"] == "unknown"
    assert payload["verification_status"] == "unknown"
    assert payload["execution_attempted"] is True
    assert _latest_outcome(store_fc).status == "unknown"

    # 3. FunctionCallAdapter with raise_on_blocked=True raises PostconditionFailedError
    adapter_strict = FunctionCallAdapter(boundary_fc, raise_on_blocked=True)
    adapter_strict.register_tool(
        "write_file", lambda path, content: "SHOULD_NOT_SUCCEED", verb="write"
    )
    with pytest.raises(PostconditionFailedError):
        adapter_strict.execute_call(
            {
                "id": "call_noverifier_strict",
                "name": "write_file",
                "arguments": {"path": str(workspace / "nv2.txt"), "content": "hello"},
            }
        )
