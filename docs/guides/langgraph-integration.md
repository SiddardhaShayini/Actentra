# LangChain & LangGraph Integration Guide

## 1. Prerequisites
- Python `>= 3.12`
- `actentra` installed (optional: `langchain-core>=0.3`, `langgraph>=0.2`)

## 2. Installation
```powershell
pip install actentra
# Optional framework extras:
pip install "actentra[langgraph]"
```

## 3. Minimal Working Example
```python
from pathlib import Path
from actentra import Boundary, path_resource, wrap_langgraph_tools

ws = Path("./workspace").resolve()
ws.mkdir(exist_ok=True)
(ws / "notes.txt").write_text("Quarterly summary\n", encoding="utf-8")
ws_prefix = path_resource(ws).removeprefix("path:")

policy_yaml = f"""
version: 1
policy_id: langgraph-guide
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
    reason: "Allow workspace read"
"""

boundary = Boundary.from_yaml(policy_yaml=policy_yaml, receipts_db="lg.db", workspace_root=ws)

def read_file(path: str) -> str:
    return (ws / path).read_text(encoding="utf-8")

node = wrap_langgraph_tools([read_file], boundary)
result = node.invoke({
    "messages": [{"role": "assistant", "tool_calls": [{"id": "c1", "name": "read_file", "args": {"path": "notes.txt"}}]}]
})
print(result["messages"][0])
```

## 4. Tool Registration & Schema Extraction
- `LangChainToolWrapper` automatically extracts JSON Schema from `tool.args_schema` (dict or Pydantic v1/v2 `model_json_schema()`) or accepts an explicit `input_schema` dict.
- Pass `allow_underlying_access=False` (default in `wrap_langgraph_tools`) to disable `.underlying` access.

## 5. Policy, Identity, & Approval Configuration
- Pass `caller_context` (with optional `DelegationGrant`) and `provenance` to `LangChainToolWrapper(...)` or `node.execute_tool_call(...)`.
- Configure `approval_callback` on `Boundary.from_yaml(...)` for `verdict: ask` rules; `approval_context_hash` binds the action, principal, delegation, and provenance.

## 6. Execution, Error Handling, & Audit Receipts
- `LangGraphToolAdapter.invoke()` returns `{"messages": [...]}` with `status: "success"` or `status: "error"`.
- Blocked actions, schema failures, and postcondition failures (`outcome_status: "unknown" | "failure"`) always map to `status: "error"` and are never retried automatically.
- Inspect receipts via `boundary.receipt_store.query_records(limit=20)`.

## 7. Security Limitations
- Mode A runs in-process; if the application retains a separate reference to the unwrapped callable, Python code in the same process could invoke it directly.
- Complex Pydantic `$ref`/`$defs` schemas should be passed as an explicit `input_schema` dict.
