# LlamaIndex Integration Guide

## 1. Prerequisites
- Python `>= 3.12`
- `actentra` installed (optional: `llama-index-core>=0.11`)

## 2. Installation
```powershell
pip install actentra
# Optional framework extra:
pip install "actentra[llamaindex]"
```

## 3. Minimal Working Example
```python
from pathlib import Path
from actentra import Boundary, path_resource, wrap_llamaindex_tool

ws = Path("./workspace").resolve()
ws.mkdir(exist_ok=True)
(ws / "notes.txt").write_text("Hello LlamaIndex\n", encoding="utf-8")
ws_prefix = path_resource(ws).removeprefix("path:")

policy_yaml = f"""
version: 1
policy_id: llamaindex-guide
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

boundary = Boundary.from_yaml(policy_yaml=policy_yaml, receipts_db="li.db", workspace_root=ws)

def read_file(path: str) -> str:
    return (ws / path).read_text(encoding="utf-8")

wrapped = wrap_llamaindex_tool(
    read_file,
    boundary,
    tool_name="read_file",
    verb="read",
    resource_fn=lambda args: path_resource(args["path"], workspace_root=ws),
    allow_underlying_access=False,
)
print(wrapped.call(path="notes.txt"))
```

## 4. Tool Registration, Policy, Identity, & Approvals
- `LlamaIndexToolWrapper` reads `metadata.name`, `metadata.description`, and auto-extracts JSON Schema from `metadata.fn_schema` when present.
- Pass `caller_context`, `provenance`, `user_goal`, and `allow_underlying_access=False` at wrapper construction.

## 5. Execution, Error Handling, & Audit Receipts
- Mediates `.call(*args, **kwargs)` and `__call__(*args, **kwargs)`.
- Raises `AdapterValidationError`, `ActionBlockedError`, or `PostconditionFailedError` on invalid, blocked, or failed/unknown actions.
- Inspect receipts via `boundary.receipt_store.query_records(limit=20)`.

## 6. Security Limitations
- Mode A in-process wrapper; does not isolate against same-process Python code holding a direct reference to the unwrapped `FunctionTool`.
