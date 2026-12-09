"""Runnable Phase 5 multi-adapter demo (no paid APIs or external frameworks required).

Demonstrates:
1. Permitted action
2. Policy-blocked action
3. Approval-required action
4. Failed / unknown postcondition outcome
5. Receipt inspection & cross-adapter canonical_hash equivalence
   between LangGraphToolAdapter and GoogleGenAIToolAdapter.
"""

from __future__ import annotations

import tempfile
from pathlib import Path
from typing import Any

from actentra import (
    Boundary,
    GoogleGenAIToolAdapter,
    LangChainToolWrapper,
    path_resource,
    wrap_langgraph_tools,
)
from actentra_core.verdict import Decision, Verdict


def main() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp).resolve()
        ws = (root / "workspace").resolve()
        ws.mkdir(parents=True, exist_ok=True)
        note = ws / "notes.txt"
        note.write_text("Q4 roadmap verified.\n", encoding="utf-8")
        ws_prefix = path_resource(ws).removeprefix("path:")

        policy_yaml = f"""
version: 1
policy_id: phase5-demo
mode: enforce
defaults:
  verdict: deny
  reason: "Denied by default"
rules:
  - id: allow-read
    match:
      tool: read_file
      verb: read
      resource: "path:{ws_prefix}/**"
    verdict: allow
    reason: "Allow workspace reads"
  - id: ask-write
    match:
      tool: write_file
      verb: write
      resource: "path:{ws_prefix}/**"
    verdict: ask
    reason: "Require approval for workspace writes"
"""

        def approval_cb(envelope: Any, decision: Decision) -> bool:
            print(f"[APPROVAL] {envelope.action.tool} -> {decision.reason} (approved)")
            return decision.verdict == Verdict.ASK

        boundary = Boundary.from_yaml(
            policy_yaml=policy_yaml,
            receipts_db=root / "demo_receipts.db",
            workspace_root=ws,
            approval_callback=approval_cb,
        )

        def read_file(path: str) -> str:
            return (ws / path).read_text(encoding="utf-8")

        def write_file(path: str, content: str) -> str:
            (ws / path).write_text(content, encoding="utf-8")
            return "written"

        def noop_write(path: str) -> str:
            return "pretended-write"

        def delete_file(path: str) -> str:
            return f"deleted {path}"

        # Path 1: LangGraphToolAdapter
        lg_node = wrap_langgraph_tools(
            [
                LangChainToolWrapper(
                    read_file,
                    boundary,
                    tool_name="read_file",
                    verb="read",
                    resource_fn=lambda a: path_resource(a["path"], workspace_root=ws),
                    allow_underlying_access=False,
                ),
                LangChainToolWrapper(
                    write_file,
                    boundary,
                    tool_name="write_file",
                    verb="write",
                    resource_fn=lambda a: path_resource(a["path"], workspace_root=ws),
                    allow_underlying_access=False,
                ),
                LangChainToolWrapper(
                    delete_file,
                    boundary,
                    tool_name="delete_file",
                    verb="delete",
                    resource_fn=lambda a: path_resource(a["path"], workspace_root=ws),
                    allow_underlying_access=False,
                ),
            ],
            boundary,
        )

        note_abs = str(note)
        lg_out = lg_node.invoke(
            {
                "messages": [
                    {
                        "role": "assistant",
                        "tool_calls": [
                            {"id": "lg_1", "name": "read_file", "args": {"path": note_abs}},
                            {
                                "id": "lg_2",
                                "name": "write_file",
                                "args": {"path": str(ws / "out.txt"), "content": "saved"},
                            },
                            {"id": "lg_3", "name": "delete_file", "args": {"path": note_abs}},
                        ],
                    }
                ]
            }
        )
        print("LangGraph permitted:", lg_out["messages"][0]["status"])
        print("LangGraph approved :", lg_out["messages"][1]["status"])
        print("LangGraph blocked  :", lg_out["messages"][2]["status"])

        # Path 2: GoogleGenAIToolAdapter (same logical read + postcondition failure demo)
        genai = GoogleGenAIToolAdapter(boundary)
        genai.register_tool(
            "read_file",
            read_file,
            verb="read",
            resource_fn=lambda a: path_resource(a["path"], workspace_root=ws),
        )
        genai.register_tool(
            "write_file",
            noop_write,
            verb="write",
            resource_fn=lambda a: path_resource(a["path"], workspace_root=ws),
        )

        g_ok = genai.execute_function_call(
            {"id": "g_1", "name": "read_file", "args": {"path": note_abs}}
        )
        g_unk = genai.execute_function_call(
            {"id": "g_2", "name": "write_file", "args": {"path": str(ws / "missing.txt")}}
        )
        print("GenAI permitted    :", not g_ok["is_error"], g_ok["function_response"]["response"])
        print("GenAI postcond err :", g_unk["is_error"], g_unk["function_response"]["response"])

        records, total = boundary.receipt_store.query_records(limit=20, record_type="decision")
        read_hashes = {
            r.canonical_hash
            for r in records
            if (boundary.receipt_store.get_envelope(r.crossing_id) or {})
            .get("action", {})
            .get("tool")
            == "read_file"
        }
        print(f"Total decision receipts: {total}, distinct read_file hashes: {len(read_hashes)}")
        assert len(read_hashes) == 1


if __name__ == "__main__":
    main()
