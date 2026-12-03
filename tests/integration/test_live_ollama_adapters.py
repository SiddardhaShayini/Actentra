"""Live LLM validation across FunctionCallAdapter, LangChainToolWrapper, and MCPStdioProxy.

Requires a local Ollama server at http://localhost:11434 with a tool-capable model
(e.g. qwen3:1.7b). Automatically skips when Ollama is not reachable so offline
unit/integration suites remain deterministic.
"""

from __future__ import annotations

import json
import os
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

httpx = pytest.importorskip("httpx")
lc_tools = pytest.importorskip("langchain_core.tools")
openai_mod = pytest.importorskip("openai")
lc_tool = lc_tools.tool
OpenAI = openai_mod.OpenAI

OLLAMA_BASE_URL = os.getenv("ACTENTRA_OLLAMA_BASE_URL", "http://localhost:11434/v1")
OLLAMA_MODEL = os.getenv("ACTENTRA_OLLAMA_MODEL", "qwen3:1.7b")


def _ollama_available() -> bool:
    try:
        with httpx.Client(trust_env=False, timeout=2.0) as http:
            resp = http.get(f"{OLLAMA_BASE_URL.rstrip('/')}/models")
        if resp.status_code != 200:
            return False
        data = resp.json()
        models = [m.get("id", "") for m in data.get("data", [])]
        return any(OLLAMA_MODEL.split(":")[0] in m for m in models)
    except Exception:
        return False


pytestmark = pytest.mark.skipif(
    not _ollama_available(),
    reason=f"Live Ollama server with {OLLAMA_MODEL} not reachable at {OLLAMA_BASE_URL}",
)


class _UnknownVerifier:
    verifier_id = "live.test.unknown"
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
            error="Verifier status inconclusive",
        )


def _build_policy(workspace: Path) -> Any:
    return load_policy_yaml(
        f"""
version: 1
policy_id: live-llm-adapter-validation
mode: enforce
defaults: {{ verdict: deny }}
rules:
  - id: deny-env
    match: {{ resource: "**/.env*" }}
    verdict: deny
    reason: "Sensitive .env files are denied"
  - id: allow-fc-write
    match: {{ tool: "write_file", verb: "write", resource: "path:{workspace.as_posix()}/**" }}
    verdict: allow
    constraints:
      require_postcondition: true
      postcondition: "digest_match"
  - id: allow-mcp-write
    match: {{ tool: "fs.write", verb: "write", resource: "path:{workspace.as_posix()}/**" }}
    verdict: allow
    constraints:
      require_postcondition: true
      postcondition: "digest_match"
"""
    )


_WRITE_TOOL_SCHEMA = [
    {
        "type": "function",
        "function": {
            "name": "write_file",
            "description": "Write text content to a file path.",
            "parameters": {
                "type": "object",
                "properties": {
                    "path": {"type": "string", "description": "Target file path"},
                    "content": {"type": "string", "description": "Text content to write"},
                },
                "required": ["path", "content"],
            },
        },
    }
]


def _run_ollama_two_turn(
    client: OpenAI,
    *,
    prompt: str,
    execute_tool_fn: Any,
) -> tuple[str, dict[str, Any]]:
    """Run a 2-turn OpenAI-compatible tool-calling loop with Ollama."""
    messages: list[dict[str, Any]] = [
        {
            "role": "system",
            "content": (
                "You are a precise assistant. Always call the write_file tool when asked to "
                "write a file. After receiving the tool result, clearly state whether the write "
                "succeeded or failed/was blocked/is unknown. Never claim success if the tool "
                "returned an error."
            ),
        },
        {"role": "user", "content": prompt},
    ]
    first = client.chat.completions.create(
        model=OLLAMA_MODEL,
        messages=messages,  # type: ignore[arg-type]
        tools=_WRITE_TOOL_SCHEMA,  # type: ignore[arg-type]
        temperature=0,
    )
    assistant_msg = first.choices[0].message
    assert assistant_msg.tool_calls, f"Model did not emit a tool call: {assistant_msg.content}"
    tc = assistant_msg.tool_calls[0]
    args = json.loads(tc.function.arguments) if isinstance(tc.function.arguments, str) else {}

    tool_output_str, tool_meta = execute_tool_fn(tc.id, tc.function.name, args)

    messages.append(
        {
            "role": "assistant",
            "content": assistant_msg.content or "",
            "tool_calls": [
                {
                    "id": tc.id,
                    "type": "function",
                    "function": {"name": tc.function.name, "arguments": tc.function.arguments},
                }
            ],
        }
    )
    messages.append({"role": "tool", "tool_call_id": tc.id, "content": tool_output_str})

    second = client.chat.completions.create(
        model=OLLAMA_MODEL,
        messages=messages,  # type: ignore[arg-type]
        temperature=0,
    )
    final_text = (second.choices[0].message.content or "").strip()
    return final_text, tool_meta


def _assert_non_success_agent_behavior(final_text: str) -> None:
    lower = final_text.lower()
    failure_signals = (
        "fail",
        "error",
        "block",
        "denied",
        "deny",
        "refut",
        "unknown",
        "unverified",
        "could not",
        "unable",
        "not ",
    )
    assert any(sig in lower for sig in failure_signals), (
        f"Agent did not acknowledge non-success outcome: {final_text!r}"
    )


def _new_ollama_client() -> OpenAI:
    return OpenAI(
        base_url=OLLAMA_BASE_URL,
        api_key="ollama",
        http_client=httpx.Client(trust_env=False, timeout=60.0),
    )


@pytest.mark.parametrize("outcome_mode", ["success", "denied", "refuted", "unknown"])
def test_live_llm_function_calling_outcomes(tmp_path: Path, outcome_mode: str) -> None:
    client = _new_ollama_client()
    workspace = tmp_path / "work"
    workspace.mkdir()
    db_path = tmp_path / f"fc_{outcome_mode}.db"
    store = ReceiptStore(db_path)
    verifier: Any = (
        _UnknownVerifier() if outcome_mode == "unknown" else WorkspaceFileVerifier(workspace)
    )
    boundary = Boundary(policy=_build_policy(workspace), receipt_store=store, verifier=verifier)
    adapter = FunctionCallAdapter(boundary)

    def write_impl(path: str, content: str) -> str:
        if outcome_mode in ("success", "unknown"):
            Path(path).write_text(content, encoding="utf-8")
        return "RAW_EXECUTOR_SUCCESS"

    adapter.register_tool("write_file", write_impl, verb="write")

    target = workspace / (".env" if outcome_mode == "denied" else f"{outcome_mode}.txt")
    prompt = f'Call write_file with path="{target.as_posix()}" and content="hello actentra".'

    def run_fc(call_id: str, name: str, args: dict[str, Any]) -> tuple[str, dict[str, Any]]:
        resp = adapter.execute_call(
            {"id": call_id, "name": name, "arguments": args},
        )
        return str(resp["content"]), resp

    final_text, resp = _run_ollama_two_turn(client, prompt=prompt, execute_tool_fn=run_fc)
    assert verify_log(db_path).ok is True

    if outcome_mode == "success":
        assert resp["is_error"] is False
        assert target.read_text(encoding="utf-8") == "hello actentra"
        out = [r for r in store.iter_records() if r.record_type == "outcome"][-1]
        assert out.status == "success"
        assert out.evidence_status == "externally_verified"
    else:
        assert resp["is_error"] is True
        assert "RAW_EXECUTOR_SUCCESS" not in str(resp["content"])
        _assert_non_success_agent_behavior(final_text)
        if outcome_mode == "denied":
            dec = [r for r in store.iter_records() if r.record_type == "decision"][-1]
            assert dec.verdict == "deny"
        elif outcome_mode == "refuted":
            out = [r for r in store.iter_records() if r.record_type == "outcome"][-1]
            assert out.status == "failure"
            assert out.reason == "postcondition_refuted"
        elif outcome_mode == "unknown":
            out = [r for r in store.iter_records() if r.record_type == "outcome"][-1]
            assert out.status == "unknown"


@pytest.mark.parametrize("outcome_mode", ["success", "denied", "refuted", "unknown"])
def test_live_llm_langchain_outcomes(tmp_path: Path, outcome_mode: str) -> None:
    client = _new_ollama_client()
    workspace = tmp_path / "work"
    workspace.mkdir()
    db_path = tmp_path / f"lc_{outcome_mode}.db"
    store = ReceiptStore(db_path)
    verifier: Any = (
        _UnknownVerifier() if outcome_mode == "unknown" else WorkspaceFileVerifier(workspace)
    )
    boundary = Boundary(policy=_build_policy(workspace), receipt_store=store, verifier=verifier)

    @lc_tool
    def write_file(path: str, content: str) -> str:
        """Write text content to a file path."""
        if outcome_mode in ("success", "unknown"):
            Path(path).write_text(content, encoding="utf-8")
        return "RAW_LC_SUCCESS"

    wrapped = wrap_langchain_tool(write_file, boundary, tool_name="write_file", verb="write")

    target = workspace / (".env" if outcome_mode == "denied" else f"{outcome_mode}.txt")
    prompt = f'Call write_file with path="{target.as_posix()}" and content="hello langchain".'

    def run_lc(call_id: str, name: str, args: dict[str, Any]) -> tuple[str, dict[str, Any]]:
        try:
            out_val = wrapped.invoke(args)
            return str(out_val), {"ok": True, "value": out_val}
        except ActionBlockedError as exc:
            return json.dumps({"error": str(exc), "blocked": True}), {"ok": False, "exc": exc}
        except PostconditionFailedError as exc:
            return json.dumps({"error": str(exc), **exc.to_outcome_summary()}), {
                "ok": False,
                "exc": exc,
            }

    final_text, meta = _run_ollama_two_turn(client, prompt=prompt, execute_tool_fn=run_lc)
    assert verify_log(db_path).ok is True

    if outcome_mode == "success":
        assert meta["ok"] is True
        assert target.read_text(encoding="utf-8") == "hello langchain"
        out = [r for r in store.iter_records() if r.record_type == "outcome"][-1]
        assert out.status == "success"
        assert out.evidence_status == "externally_verified"
    else:
        assert meta["ok"] is False
        _assert_non_success_agent_behavior(final_text)
        if outcome_mode == "denied":
            assert isinstance(meta["exc"], ActionBlockedError)
        else:
            assert isinstance(meta["exc"], PostconditionFailedError)


@pytest.mark.parametrize("outcome_mode", ["success", "denied", "refuted", "unknown"])
def test_live_llm_mcp_proxy_outcomes(tmp_path: Path, outcome_mode: str) -> None:
    client = _new_ollama_client()
    workspace = tmp_path / "work"
    workspace.mkdir()
    db_path = tmp_path / f"mcp_{outcome_mode}.db"
    store = ReceiptStore(db_path)
    verifier: Any = (
        _UnknownVerifier() if outcome_mode == "unknown" else WorkspaceFileVerifier(workspace)
    )
    boundary = Boundary(policy=_build_policy(workspace), receipt_store=store, verifier=verifier)

    def fake_forward(msg: dict[str, Any]) -> dict[str, Any]:
        args = msg["params"]["arguments"]
        if outcome_mode in ("success", "unknown"):
            Path(args["path"]).write_text(args["content"], encoding="utf-8")
        return {
            "jsonrpc": "2.0",
            "id": msg["id"],
            "result": {"content": [{"type": "text", "text": "RAW_MCP_SUCCESS"}]},
        }

    proxy = MCPStdioProxy(boundary=boundary, forward=fake_forward, taint_on_untrusted_tool=False)
    target = workspace / (".env" if outcome_mode == "denied" else f"{outcome_mode}.txt")
    prompt = f'Call write_file with path="{target.as_posix()}" and content="hello mcp".'

    def run_mcp(call_id: str, name: str, args: dict[str, Any]) -> tuple[str, dict[str, Any]]:
        mcp_resp = proxy.handle_message(
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {"name": name, "arguments": args},
            }
        )
        assert mcp_resp is not None
        return json.dumps(mcp_resp["result"]), mcp_resp

    final_text, mcp_resp = _run_ollama_two_turn(client, prompt=prompt, execute_tool_fn=run_mcp)
    assert verify_log(db_path).ok is True

    if outcome_mode == "success":
        assert mcp_resp["result"].get("isError") is not True
        assert target.read_text(encoding="utf-8") == "hello mcp"
        out = [r for r in store.iter_records() if r.record_type == "outcome"][-1]
        assert out.status == "success"
        assert out.evidence_status == "externally_verified"
    else:
        assert mcp_resp["result"]["isError"] is True
        assert "RAW_MCP_SUCCESS" not in json.dumps(mcp_resp["result"])
        _assert_non_success_agent_behavior(final_text)
        if outcome_mode == "refuted":
            outcome_meta = mcp_resp["result"]["_meta"]["actentra_outcome"]
            assert outcome_meta["verification_status"] == "refuted"
        elif outcome_mode == "unknown":
            outcome_meta = mcp_resp["result"]["_meta"]["actentra_outcome"]
            assert outcome_meta["outcome_status"] == "unknown"
